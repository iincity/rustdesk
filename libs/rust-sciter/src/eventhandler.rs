use capi::scbehavior::*;
use capi::scdom::HELEMENT;
use capi::sctypes::*;
use dom::event::EventHandler;
use value::Value;

#[repr(C)]
pub(crate) struct WindowHandler<T> {
	pub hwnd: HWINDOW,
	pub handler: T,
}

#[repr(C)]
pub(crate) struct BoxedHandler {
	pub handler: Box<dyn EventHandler>,
}

fn is_detach_event(evtg: UINT, params: LPVOID) -> bool {
	let evtg = EVENT_GROUPS(evtg);
	if evtg == EVENT_GROUPS::HANDLE_INITIALIZATION {
		assert!(!params.is_null());
		let scnm = params as *const INITIALIZATION_EVENTS;
		let cmd = unsafe { *scnm };
		if cmd == INITIALIZATION_EVENTS::BEHAVIOR_DETACH {
			return true;
		}
	}
	false
}

pub(crate) extern "system" fn _event_handler_window_proc<T: EventHandler>(
	tag: LPVOID,
	_he: ::capi::scdom::HELEMENT,
	evtg: UINT,
	params: LPVOID,
) -> BOOL {
	let boxed = tag as *mut WindowHandler<T>;
	let tuple: &mut WindowHandler<T> = unsafe { &mut *boxed };

	let hroot: HELEMENT = if let Ok(root) = ::dom::Element::from_window(tuple.hwnd) {
		root.as_ptr()
	} else {
		::std::ptr::null_mut()
	};

	// custom initialization (because there is no DOM in plain window)
	if is_detach_event(evtg, params) {
		tuple.handler.detached(hroot);

		// here we drop our tuple
		let ptr = unsafe { Box::from_raw(boxed) };
		drop(ptr);

		return true as BOOL;
	}

	process_events(&mut tuple.handler, hroot, evtg, params)
}

pub(crate) extern "system" fn _event_handler_behavior_proc(tag: LPVOID, he: HELEMENT, evtg: UINT, params: LPVOID) -> BOOL {
	// reconstruct pointer to Handler
	let boxed = tag as *mut BoxedHandler;
	let me = unsafe { &mut *boxed };
	let me = &mut *me.handler;

	if is_detach_event(evtg, params) {
		me.detached(he);

		// here we drop our handler
		let ptr = unsafe { Box::from_raw(boxed) };
		drop(ptr);

		return true as BOOL;
	}

	process_events(me, he, evtg, params)
}

pub(crate) extern "system" fn _event_handler_proc<T: EventHandler>(tag: LPVOID, he: HELEMENT, evtg: UINT, params: LPVOID) -> BOOL {
	// reconstruct pointer to Handler
	let boxed = tag as *mut T;
	let me = unsafe { &mut *boxed };

	if is_detach_event(evtg, params) {
		me.detached(he);

		// here we drop our handler
		let ptr = unsafe { Box::from_raw(boxed) };
		drop(ptr);

		return true as BOOL;
	}

	process_events(me, he, evtg, params)
}

fn process_events(me: &mut dyn EventHandler, he: HELEMENT, evtg: UINT, params: LPVOID) -> BOOL {
	let evtg = EVENT_GROUPS(evtg);
	if he.is_null()
		&& evtg != EVENT_GROUPS::SUBSCRIPTIONS_REQUEST
		&& evtg != EVENT_GROUPS::HANDLE_BEHAVIOR_EVENT
		&& evtg != EVENT_GROUPS::HANDLE_INITIALIZATION
		&& evtg != EVENT_GROUPS::HANDLE_SOM
	{
		eprintln!("[sciter] warning! null element for {:04X}", evtg.0);
	}

	let result = match evtg {
		EVENT_GROUPS::SUBSCRIPTIONS_REQUEST => {
			assert!(!params.is_null());
			let scnm = params as *mut EVENT_GROUPS;
			let nm = unsafe { &mut *scnm };
			let handled = me.get_subscription();
			if let Some(needed) = handled {
				*nm = needed;
			}
			handled.is_some()
		}

		EVENT_GROUPS::HANDLE_INITIALIZATION => {
			assert!(!params.is_null());
			let scnm = params as *mut INITIALIZATION_PARAMS;
			let nm = unsafe { &mut *scnm };
			match nm.cmd {
				INITIALIZATION_EVENTS::BEHAVIOR_DETACH => {
					me.detached(he);
				}

				INITIALIZATION_EVENTS::BEHAVIOR_ATTACH => {
					me.attached(he);
				}
			};
			true
		}

		EVENT_GROUPS::HANDLE_SOM => {
			assert!(!params.is_null());
			let scnm = params as *mut SOM_PARAMS;
			let nm = unsafe { &mut *scnm };
			match nm.cmd {
				SOM_EVENTS::SOM_GET_PASSPORT => {
					if let Some(asset) = me.get_asset() {
						nm.result.passport = asset.get_passport();
						return true as BOOL;
					}
				}

				SOM_EVENTS::SOM_GET_ASSET => {
					if let Some(asset) = me.get_asset() {
						nm.result.asset = asset;
						return true as BOOL;
					}
				}
			};
			false
		}

		EVENT_GROUPS::HANDLE_BEHAVIOR_EVENT => {
			assert!(!params.is_null());
			let scnm = params as *const BEHAVIOR_EVENT_PARAMS;
			let nm = unsafe { &*scnm };

			use dom::event::EventReason;
			let Some((code, phase)) = decode_behavior_event(nm.cmd) else {
				eprintln!("[sciter] warning! unknown behavior event {:08X}", nm.cmd);
				return false as BOOL;
			};
			let reason = match code {
				BEHAVIOR_EVENTS::EDIT_VALUE_CHANGED | BEHAVIOR_EVENTS::EDIT_VALUE_CHANGING => EventReason::EditChanged(nm.reason as UINT),

				BEHAVIOR_EVENTS::VIDEO_BIND_RQ => EventReason::VideoBind(nm.reason as LPVOID),

				_ => EventReason::General(nm.reason as UINT),
			};

			if he.is_null() && code != BEHAVIOR_EVENTS::MEDIA_CHANGED {
				eprintln!("[sciter] warning! null element for {:?}:{:?}", evtg, code);
			}

			if phase == PHASE_MASK::SINKING {
				// catch this only once
				match code {
					BEHAVIOR_EVENTS::DOCUMENT_COMPLETE => {
						me.document_complete(he, nm.heTarget);
					}
					BEHAVIOR_EVENTS::DOCUMENT_CLOSE => {
						me.document_close(he, nm.heTarget);
					}
					_ => (),
				};
			}

			let handled = me.on_event(he, nm.he, nm.heTarget, code, phase, reason);
			handled
		}

		EVENT_GROUPS::HANDLE_SCRIPTING_METHOD_CALL => {
			assert!(!params.is_null());
			let scnm = params as *mut SCRIPTING_METHOD_PARAMS;
			let nm = unsafe { &mut *scnm };
			let name = u2s!(nm.name);
			let argv = unsafe { Value::unpack_from(nm.argv, nm.argc) };
			let rv = me.on_script_call(he, &name, &argv);
			let handled = if let Some(v) = rv {
				v.pack_to(&mut nm.result);
				true
			} else {
				false
			};
			handled
		}

		EVENT_GROUPS::HANDLE_METHOD_CALL => {
			assert!(!params.is_null());
			let scnm = params as *const METHOD_PARAMS;
			let nm = unsafe { &*scnm };
			let method = nm.method;
			use capi::scbehavior::BEHAVIOR_METHOD_IDENTIFIERS::*;

			// output values
			let mut method_value = Value::new();
			let mut is_empty = false;

			let handled = {
				// unpack method parameters
				use dom::event::MethodParams;
				let reason = match method {
					id if id == DO_CLICK as UINT => MethodParams::Click,
					id if id == IS_EMPTY as UINT => MethodParams::IsEmpty(&mut is_empty),
					id if id == GET_VALUE as UINT => MethodParams::GetValue(&mut method_value),
					id if id == SET_VALUE as UINT => {
						// Value from Sciter.
						let payload = params as *const VALUE_PARAMS;
						let pm = unsafe { &*payload };
						MethodParams::SetValue(Value::from(&pm.value))
					}

					_ => MethodParams::Custom(method, params),
				};

				// call event handler
				let handled = me.on_method_call(he, reason);
				handled
			};

			if handled {
				// Pack values back to Sciter.
				match method {
					id if id == GET_VALUE as UINT => {
						let payload = params as *mut VALUE_PARAMS;
						let pm = unsafe { &mut *payload };
						method_value.pack_to(&mut pm.value);
					}

					id if id == IS_EMPTY as UINT => {
						let payload = params as *mut IS_EMPTY_PARAMS;
						let pm = unsafe { &mut *payload };
						pm.is_empty = is_empty as UINT;
					}

					_ => {}
				}
			}
			// we've done here
			handled
		}

		EVENT_GROUPS::HANDLE_TIMER => {
			assert!(!params.is_null());
			let scnm = params as *const TIMER_PARAMS;
			let nm = unsafe { &*scnm };
			let handled = me.on_timer(he, nm.timerId as u64);
			handled
		}

		EVENT_GROUPS::HANDLE_DRAW => {
			assert!(!params.is_null());
			let scnm = params as *const DRAW_PARAMS;
			let nm = unsafe { &*scnm };
			let handled = me.on_draw(he, nm.gfx, &nm.area, nm.layer);
			handled
		}

		// unknown `EVENT_GROUPS` notification
		_ => {
			eprintln!("[sciter] warning! unknown event group {:04X}", evtg.0);
			false
		}
	};
	return result as BOOL;
}

fn decode_behavior_event(cmd: UINT) -> Option<(BEHAVIOR_EVENTS, PHASE_MASK)> {
	let event_code = cmd & 0x0_0FFF;
	// Sciter can add event IDs; only values declared by this binding may become Rust enums.
	if !matches!(
		event_code,
		0x000..=0x00B
			| 0x010..=0x013
			| 0x015..=0x01C
			| 0x080
			| 0x08E..=0x092
			| 0x095..=0x09F
			| 0x0A0
			| 0x0C0..=0x0C4
			| 0x0D1..=0x0D4
			| 0x0E0..=0x0E2
			| 0x0F0..=0x0F1
			| 0x100
	) {
		return None;
	}

	let phase_code = cmd & 0xFFFF_F000;
	if !matches!(phase_code, 0x0000 | 0x8000 | 0x1_0000 | 0x1_8000) {
		return None;
	}

	// The preceding checks restrict both transmute inputs to declared ABI discriminants.
	let code = unsafe { ::std::mem::transmute(event_code) };
	let phase = unsafe { ::std::mem::transmute(phase_code) };
	Some((code, phase))
}

#[cfg(test)]
mod tests {
	use super::*;

	struct IgnoreEvents;

	impl EventHandler for IgnoreEvents {
		fn on_event(
			&mut self,
			_: HELEMENT,
			_: HELEMENT,
			_: HELEMENT,
			_: BEHAVIOR_EVENTS,
			_: PHASE_MASK,
			_: crate::dom::event::EventReason,
		) -> bool {
			panic!("unknown native event must not reach the application handler");
		}

		fn on_method_call(&mut self, _: HELEMENT, params: crate::dom::event::MethodParams) -> bool {
			matches!(params, crate::dom::event::MethodParams::Custom(0x101, _))
		}
	}

	#[test]
	fn ignores_unknown_behavior_event_codes() {
		let mut handler = IgnoreEvents;
		let mut params = BEHAVIOR_EVENT_PARAMS {
			cmd: 0x1d,
			heTarget: std::ptr::null_mut(),
			he: std::ptr::null_mut(),
			reason: 0,
			data: Default::default(),
			name: std::ptr::null(),
		};

		let handled = process_events(
			&mut handler,
			std::ptr::null_mut(),
			EVENT_GROUPS::HANDLE_BEHAVIOR_EVENT.0,
			&mut params as *mut _ as LPVOID,
		);

		assert_eq!(handled, false as BOOL);
	}

	#[test]
	fn rejects_gaps_between_declared_behavior_events() {
		assert!(decode_behavior_event(0x0c).is_none());
		assert!(decode_behavior_event(0x14).is_none());
	}

	#[test]
	fn custom_method_id_does_not_abort_event_dispatch() {
		let mut handler = IgnoreEvents;
		let mut params = METHOD_PARAMS { method: 0x101 };
		let handled = process_events(
			&mut handler,
			std::ptr::null_mut(),
			EVENT_GROUPS::HANDLE_METHOD_CALL.0,
			&mut params as *mut _ as LPVOID,
		);
		assert_eq!(handled, true as BOOL);
	}

	#[test]
	fn ignores_unknown_behavior_event_phases() {
		let mut handler = IgnoreEvents;
		let mut params = BEHAVIOR_EVENT_PARAMS {
			cmd: BEHAVIOR_EVENTS::BUTTON_CLICK as UINT | 0x2_0000,
			heTarget: std::ptr::null_mut(),
			he: std::ptr::null_mut(),
			reason: 0,
			data: Default::default(),
			name: std::ptr::null(),
		};

		let handled = process_events(
			&mut handler,
			std::ptr::null_mut(),
			EVENT_GROUPS::HANDLE_BEHAVIOR_EVENT.0,
			&mut params as *mut _ as LPVOID,
		);

		assert_eq!(handled, false as BOOL);
	}

	#[test]
	fn decodes_known_behavior_events_and_phases() {
		let decoded = decode_behavior_event(BEHAVIOR_EVENTS::BUTTON_CLICK as UINT | PHASE_MASK::SINKING as UINT);

		assert_eq!(decoded, Some((BEHAVIOR_EVENTS::BUTTON_CLICK, PHASE_MASK::SINKING)));
	}
}
