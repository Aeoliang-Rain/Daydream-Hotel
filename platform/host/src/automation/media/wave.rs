//! A single bounded, non-looping PCM buffer. No file names, URLs, device
//! identifiers or decoder commands are accepted by the native transport.
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use windows::{Win32::Media::Audio::*, core::PSTR};
const HEADER: u32 = std::mem::size_of::<WAVEHDR>() as u32;
pub(super) const RATE: usize = 48000 * 4;
pub(super) const MAX: usize = RATE * 300;
pub(super) struct Output {
    stop: Option<mpsc::Sender<()>>,
    live: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Drop for Output {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}
impl Output {
    pub(super) fn active(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }
    pub(super) fn play(
        mut data: Vec<u8>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Option<Self> {
        if data.len() < 4 || data.len() > MAX || !data.len().is_multiple_of(4) {
            return None;
        }
        let (tx, rx) = mpsc::channel();
        let (ready, started) = mpsc::sync_channel(1);
        let live = Arc::new(AtomicBool::new(false));
        let current = live.clone();
        let worker = std::thread::Builder::new()
            .name("hotel-output".into())
            .spawn(move || {
                let fmt = WAVEFORMATEX {
                    wFormatTag: WAVE_FORMAT_PCM as u16,
                    nChannels: 2,
                    nSamplesPerSec: 48000,
                    nAvgBytesPerSec: RATE as u32,
                    nBlockAlign: 4,
                    wBitsPerSample: 16,
                    cbSize: 0,
                };
                let mut device = HWAVEOUT::default();
                // SAFETY: all handles and backing memory are confined to this
                // thread. The PCM allocation and header never move or get read
                // during playback. Unprepare must succeed before releasing either.
                unsafe {
                    if waveOutOpen(
                        Some(&mut device),
                        WAVE_MAPPER,
                        &fmt,
                        None,
                        None,
                        CALLBACK_NULL,
                    ) != 0
                    {
                        return;
                    }
                    let mut header = Box::new(WAVEHDR {
                        lpData: PSTR(data.as_mut_ptr()),
                        dwBufferLength: data.len() as u32,
                        ..Default::default()
                    });
                    let ptr = std::ptr::from_mut(header.as_mut());
                    if waveOutPrepareHeader(device, ptr, HEADER) == 0 {
                        if waveOutWrite(device, ptr, HEADER) == 0 {
                            current.store(true, Ordering::Release);
                            let _ = ready.send(());
                            // Unprepare returns WAVERR_STILLPLAYING while queued.
                            // On cancellation reset the device before releasing it.
                            while rx.recv_timeout(Duration::from_millis(100))
                                == Err(mpsc::RecvTimeoutError::Timeout)
                            {
                                if waveOutUnprepareHeader(device, ptr, HEADER) == 0 {
                                    current.store(false, Ordering::Release);
                                    let _ = waveOutClose(device);
                                    return;
                                }
                            }
                            current.store(false, Ordering::Release);
                            let _ = waveOutReset(device);
                        }
                        if waveOutUnprepareHeader(device, ptr, HEADER) != 0 {
                            // A broken driver might retain the pointer. Quarantine
                            // the allocation and its quota rather than free in use.
                            std::mem::forget((data, header, permit));
                            return;
                        }
                    }
                    let _ = waveOutClose(device);
                }
                drop(permit);
            })
            .ok()?;
        let out = Self {
            stop: Some(tx),
            live,
            worker: Some(worker),
        };
        started.recv_timeout(Duration::from_secs(2)).ok()?;
        Some(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires a Windows audio endpoint"]
    fn queue_and_stop_silent_pcm() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let acquire = || slots.clone().try_acquire_owned().unwrap();
        assert!(Output::play(vec![1, 2, 3], acquire()).is_none());
        let playing = Output::play(vec![0; RATE * 3], acquire()).unwrap();
        std::thread::sleep(Duration::from_millis(270));
        assert!(playing.active());
        assert_eq!(slots.available_permits(), 0);
        drop(playing);
        let done = Output::play(vec![0; RATE / 5], acquire()).unwrap();
        for _ in 0..25 {
            if !done.active() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!done.active());
        assert_eq!(slots.available_permits(), 1);
    }
}
