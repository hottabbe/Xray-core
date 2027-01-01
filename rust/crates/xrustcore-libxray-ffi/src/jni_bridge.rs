//! JNI entry points and Java callback bridge for `libXray.LibXray`.
#![allow(unsafe_code)]

use std::{ffi::c_void, sync::Arc};

use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JClass, JObject, JString, JValue},
    sys::{JNI_FALSE, JNI_VERSION_1_6, jboolean, jint, jlong, jstring},
};

fn java_string(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Result<String, jni::errors::Error> {
    if value.is_null() {
        return Ok(String::new());
    }
    Ok(env.get_string(value)?.into())
}

fn new_java_string(env: &JNIEnv<'_>, value: &str) -> jstring {
    match env.new_string(value) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn throw(env: &mut JNIEnv<'_>, message: &str) {
    let _ = env.throw_new("java/lang/Exception", message);
}

fn clear_exception(env: &mut JNIEnv<'_>) {
    let _ = env.exception_clear();
}

fn protect_callback(vm: JavaVM, controller: GlobalRef) -> impl Fn(i32) -> bool + Send + Sync {
    move |fd| call_protect(&vm, &controller, fd)
}

fn call_protect(vm: &JavaVM, controller: &GlobalRef, fd: i32) -> bool {
    // Tokio workers outlive each core instance. Attach as daemon threads so
    // an idle worker never prevents a host JVM from shutting down.
    let mut env = match vm.attach_current_thread_as_daemon() {
        Ok(env) => env,
        Err(_) => {
            libxray_core::note_socket_protect_failure("jni_attach");
            return false;
        }
    };
    let result = env.with_local_frame(8, |env| -> jni::errors::Result<bool> {
        let value = env.call_method(
            controller,
            "protectFd",
            "(J)Z",
            &[JValue::Long(i64::from(fd))],
        )?;
        value.z()
    });
    match result {
        Ok(value) => value,
        Err(error) => {
            clear_exception(&mut env);
            let reason = if matches!(error, jni::errors::Error::JavaException) {
                "exception"
            } else {
                "jni_error"
            };
            libxray_core::note_socket_protect_failure(reason);
            false
        }
    }
}

fn process_finder_callback(
    vm: JavaVM,
    finder: GlobalRef,
) -> impl Fn(&str, &str, u16, &str, u16) -> i64 + Send + Sync {
    move |network, src_ip, src_port, dest_ip, dest_port| {
        call_process_finder(&vm, &finder, network, src_ip, src_port, dest_ip, dest_port)
    }
}

fn call_process_finder(
    vm: &JavaVM,
    finder: &GlobalRef,
    network: &str,
    src_ip: &str,
    src_port: u16,
    dest_ip: &str,
    dest_port: u16,
) -> i64 {
    let mut env = match vm.attach_current_thread_as_daemon() {
        Ok(env) => env,
        Err(_) => return -1,
    };
    let result = env.with_local_frame(16, |env| -> jni::errors::Result<i64> {
        let network = env.new_string(network)?;
        let src_ip = env.new_string(src_ip)?;
        let dest_ip = env.new_string(dest_ip)?;
        let value = env.call_method(
            finder,
            "findProcessByConnection",
            "(Ljava/lang/String;Ljava/lang/String;JLjava/lang/String;J)J",
            &[
                JValue::Object(&network),
                JValue::Object(&src_ip),
                JValue::Long(i64::from(src_port)),
                JValue::Object(&dest_ip),
                JValue::Long(i64::from(dest_port)),
            ],
        )?;
        value.j()
    });
    match result {
        Ok(value) => value,
        Err(_) => {
            clear_exception(&mut env);
            -1
        }
    }
}

/// `System.loadLibrary("xrustcore_libxray")` entry point.
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(_vm: *mut jni::sys::JavaVM, _reserved: *mut c_void) -> jint {
    JNI_VERSION_1_6
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_libXray_LibXray_invoke<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    request: JString<'local>,
) -> jstring {
    let response = match java_string(&mut env, &request) {
        Ok(request) => libxray_core::invoke(&request),
        Err(_) => r#"{"success":false,"data":null,"error":"invalid string argument"}"#.to_owned(),
    };
    new_java_string(&env, &response)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_libXray_LibXray_probeHrayRoute12<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    address: JString<'local>,
    port: jlong,
    stream_json: JString<'local>,
) -> jboolean {
    let address = match java_string(&mut env, &address) {
        Ok(value) => value,
        Err(_) => return JNI_FALSE,
    };
    let stream_json = match java_string(&mut env, &stream_json) {
        Ok(value) => value,
        Err(_) => return JNI_FALSE,
    };
    let Ok(port) = i32::try_from(port) else {
        return JNI_FALSE;
    };
    libxray_core::probe_hray_route12(&address, port, &stream_json) as jboolean
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_libXray_LibXray_registerDialerController<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    controller: JObject<'local>,
) {
    if controller.is_null() {
        libxray_core::register_dialer_controller(None);
        return;
    }
    let vm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(_) => return,
    };
    let controller = match env.new_global_ref(&controller) {
        Ok(controller) => controller,
        Err(_) => return,
    };
    libxray_core::register_dialer_controller(Some(Arc::new(protect_callback(vm, controller))));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_libXray_LibXray_registerListenerController<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    controller: JObject<'local>,
) {
    if controller.is_null() {
        libxray_core::register_listener_controller(None);
        return;
    }
    let vm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(_) => return,
    };
    let controller = match env.new_global_ref(&controller) {
        Ok(controller) => controller,
        Err(_) => return,
    };
    libxray_core::register_listener_controller(Some(Arc::new(protect_callback(vm, controller))));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_libXray_LibXray_registerProcessFinder<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    finder: JObject<'local>,
    sdk_version: jlong,
) {
    let sdk_version = i32::try_from(sdk_version).unwrap_or(i32::MAX);
    if finder.is_null() {
        libxray_core::register_process_finder(None, 0);
        return;
    }
    let vm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(_) => return,
    };
    let finder = match env.new_global_ref(&finder) {
        Ok(finder) => finder,
        Err(_) => return,
    };
    libxray_core::register_process_finder(
        Some(Arc::new(process_finder_callback(vm, finder))),
        sdk_version,
    );
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_libXray_LibXray_setDNS<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    controller: JObject<'local>,
    server: JString<'local>,
) {
    if controller.is_null() {
        throw(&mut env, "dns dialer controller is nil");
        return;
    }
    let server = match java_string(&mut env, &server) {
        Ok(server) => server,
        Err(_) => {
            throw(&mut env, "invalid DNS server string");
            return;
        }
    };
    let vm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(_) => {
            throw(&mut env, "Java VM is not available");
            return;
        }
    };
    let controller = match env.new_global_ref(&controller) {
        Ok(controller) => controller,
        Err(_) => {
            throw(&mut env, "unable to retain dialer controller");
            return;
        }
    };
    let protect = Arc::new(protect_callback(vm, controller));
    if let Err(error) = libxray_core::set_dns(protect, &server) {
        throw(&mut env, &error);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_libXray_LibXray_resetDNS<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    libxray_core::reset_dns();
}
