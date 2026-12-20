use super::Safe;
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    },
    core::PCWSTR,
};
use zeroize::{Zeroize, Zeroizing};

pub(super) fn crypt(label: &str, seal: bool, data: &[u8]) -> Safe<Zeroizing<Vec<u8>>> {
    fn blob(bytes: &[u8]) -> Safe<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into().map_err(|_| ())?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }
    let input = blob(data)?;
    let entropy = blob(label.as_bytes())?;
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: DPAPI reads the two borrowed slices only during this call. Windows
    // allocates the output and transfers exclusive ownership to us on success.
    unsafe {
        if seal {
            CryptProtectData(
                &input,
                PCWSTR::null(),
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                None,
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
        .map_err(|_| ())?;
        if output.pbData.is_null() {
            return Err(());
        }
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let copy = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        let _ = LocalFree(Some(HLOCAL(output.pbData.cast())));
        Ok(copy)
    }
}
