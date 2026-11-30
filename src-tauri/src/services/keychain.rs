//! macOS Keychain access. Secrets never enter a command line, settings file or log.
use std::sync::Arc;

pub(super) trait CredentialStore: Send + Sync {
    fn get(&self, account: &str) -> Result<Option<String>, String>;
    fn set(&self, account: &str, secret: &str) -> Result<(), String>;
    fn remove(&self, account: &str) -> Result<(), String>;
}

pub(super) fn native_store() -> Arc<dyn CredentialStore> {
    Arc::new(NativeKeychain)
}

struct NativeKeychain;

#[cfg(target_os = "macos")]
mod native {
    use super::{CredentialStore, NativeKeychain};
    use std::{ffi::c_void, ptr};

    const SERVICE: &[u8] = b"com.chengqing.cleaner.ai";
    const NOT_FOUND: i32 = -25300;
    type Item = *mut c_void;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainFindGenericPassword(
            keychain: *const c_void,
            service_len: u32,
            service: *const u8,
            account_len: u32,
            account: *const u8,
            password_len: *mut u32,
            password: *mut *mut c_void,
            item: *mut Item,
        ) -> i32;
        fn SecKeychainAddGenericPassword(
            keychain: *const c_void,
            service_len: u32,
            service: *const u8,
            account_len: u32,
            account: *const u8,
            password_len: u32,
            password: *const c_void,
            item: *mut Item,
        ) -> i32;
        fn SecKeychainItemModifyAttributesAndData(
            item: Item,
            attributes: *const c_void,
            length: u32,
            data: *const c_void,
        ) -> i32;
        fn SecKeychainItemFreeContent(attributes: *mut c_void, data: *mut c_void) -> i32;
        fn SecKeychainItemDelete(item: Item) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(value: *const c_void);
    }

    fn error(status: i32) -> String {
        match status {
            -128 | -25293 | -25308 => "未获准访问 macOS 钥匙串；请允许凭据访问后重试。".into(),
            _ => format!("macOS 钥匙串操作失败（状态 {status}）。"),
        }
    }

    unsafe fn find_item(account: &str) -> Result<Option<Item>, String> {
        let mut item: Item = ptr::null_mut();
        let status = unsafe {
            SecKeychainFindGenericPassword(
                ptr::null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr(),
                account.len() as u32,
                account.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item,
            )
        };
        if status == NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(error(status));
        }
        if item.is_null() {
            return Err("钥匙串未返回有效的凭据对象。".into());
        }
        Ok(Some(item))
    }

    impl CredentialStore for NativeKeychain {
        fn get(&self, account: &str) -> Result<Option<String>, String> {
            let mut length = 0u32;
            let mut data: *mut c_void = ptr::null_mut();
            let status = unsafe {
                SecKeychainFindGenericPassword(
                    ptr::null(),
                    SERVICE.len() as u32,
                    SERVICE.as_ptr(),
                    account.len() as u32,
                    account.as_ptr(),
                    &mut length,
                    &mut data,
                    ptr::null_mut(),
                )
            };
            if status == NOT_FOUND {
                return Ok(None);
            }
            if status != 0 {
                return Err(error(status));
            }
            let value = if length > 4096 {
                Err("钥匙串凭据超过长度限制，请重新保存 API Key。".to_string())
            } else if data.is_null() || length == 0 {
                Ok(String::new())
            } else {
                String::from_utf8(
                    unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length as usize) }
                        .to_vec(),
                )
                .map_err(|_| "钥匙串凭据编码无效，请重新保存 API Key。".to_string())
            };
            if !data.is_null() {
                unsafe {
                    SecKeychainItemFreeContent(ptr::null_mut(), data);
                }
            }
            value.map(Some)
        }

        fn set(&self, account: &str, secret: &str) -> Result<(), String> {
            let item = unsafe { find_item(account)? };
            let status = if let Some(item) = item {
                let status = unsafe {
                    SecKeychainItemModifyAttributesAndData(
                        item,
                        ptr::null(),
                        secret.len() as u32,
                        secret.as_ptr().cast(),
                    )
                };
                unsafe {
                    CFRelease(item);
                }
                status
            } else {
                unsafe {
                    SecKeychainAddGenericPassword(
                        ptr::null(),
                        SERVICE.len() as u32,
                        SERVICE.as_ptr(),
                        account.len() as u32,
                        account.as_ptr(),
                        secret.len() as u32,
                        secret.as_ptr().cast(),
                        ptr::null_mut(),
                    )
                }
            };
            if status == 0 {
                Ok(())
            } else {
                Err(error(status))
            }
        }

        fn remove(&self, account: &str) -> Result<(), String> {
            let Some(item) = (unsafe { find_item(account)? }) else {
                return Ok(());
            };
            let status = unsafe { SecKeychainItemDelete(item) };
            unsafe {
                CFRelease(item);
            }
            if status == 0 || status == NOT_FOUND {
                Ok(())
            } else {
                Err(error(status))
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
impl CredentialStore for NativeKeychain {
    fn get(&self, _: &str) -> Result<Option<String>, String> {
        Err("此构建尚未提供系统凭据存储。".into())
    }
    fn set(&self, _: &str, _: &str) -> Result<(), String> {
        Err("此构建尚未提供系统凭据存储。".into())
    }
    fn remove(&self, _: &str) -> Result<(), String> {
        Err("此构建尚未提供系统凭据存储。".into())
    }
}
