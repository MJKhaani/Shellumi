use super::WINDOW_TITLE;
use gpui::{Bounds, Pixels};
use shellumi_remote_desktop::{CanvasTransform, ScaleMode};
use std::process::Command;
use std::time::{Duration, Instant};

pub(super) fn verify_fit_pixels(viewport: Bounds<Pixels>, scale: f32) -> Result<(), String> {
    let transform = CanvasTransform::new(
        (0.0, 0.0),
        (
            f64::from(f32::from(viewport.size.width)),
            f64::from(f32::from(viewport.size.height)),
        ),
        (2, 2),
        ScaleMode::Fit,
        (0.0, 0.0),
    )
    .ok_or("Invalid fixture canvas bounds")?;
    let samples = [
        (0.25, 0.25, [255, 0, 0]),
        (0.75, 0.25, [0, 255, 0]),
        (0.25, 0.75, [0, 0, 255]),
        (0.75, 0.75, [0, 0, 0]),
    ];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let frame = Command::new("xwd")
            .args(["-silent", "-name", WINDOW_TITLE])
            .output()
            .map_err(|error| format!("Could not capture X11 fixture window: {error}"))?;
        if !frame.status.success() {
            return Err(format!(
                "X11 readback failed: {}",
                String::from_utf8_lossy(&frame.stderr)
            ));
        }
        let actual = samples.map(|(fx, fy, _)| {
            let x = f64::from(f32::from(viewport.origin.x))
                + transform.image_origin.0
                + transform.image_size.0 * fx;
            let y = f64::from(f32::from(viewport.origin.y))
                + transform.image_origin.1
                + transform.image_size.1 * fy;
            xwd_rgb(
                &frame.stdout,
                (x * f64::from(scale)).round() as usize,
                (y * f64::from(scale)).round() as usize,
            )
        });
        if actual.iter().zip(samples).all(|(pixel, (_, _, expected))| {
            pixel.is_some_and(|rgb| {
                rgb.into_iter()
                    .zip(expected)
                    .all(|(channel, expected)| channel.abs_diff(expected) <= 8)
            })
        }) {
            eprintln!("CASE_PASSED name=x11_fit_pixels actual={actual:?}");
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "X11 pixels at four expected image positions were {actual:?}"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn xwd_rgb(frame: &[u8], x: usize, y: usize) -> Option<[u8; 3]> {
    let word = |index: usize| {
        Some(u32::from_be_bytes(
            frame.get(index * 4..index * 4 + 4)?.try_into().ok()?,
        ))
    };
    if word(1)? != 7 || word(2)? != 2 || x >= word(4)? as usize || y >= word(5)? as usize {
        return None;
    }
    let stride = word(12)? as usize;
    let pixel_bytes = (word(11)? as usize).div_ceil(8);
    if !matches!(pixel_bytes, 3 | 4) {
        return None;
    }
    let start = word(0)? as usize + word(19)? as usize * 12 + y * stride + x * pixel_bytes;
    let bytes = frame.get(start..start + pixel_bytes)?;
    let little_endian = word(7)? == 0;
    let packed = bytes.iter().enumerate().fold(0, |value, (index, octet)| {
        let offset = if little_endian {
            index
        } else {
            pixel_bytes - 1 - index
        };
        value | (u32::from(*octet) << (offset * 8))
    });
    let channel = |index| {
        let mask = word(index)?;
        let shift = mask.trailing_zeros();
        if shift >= 32 {
            return None;
        }
        Some((((packed & mask) >> shift) * 255 / (mask >> shift)) as u8)
    };
    Some([channel(14)?, channel(15)?, channel(16)?])
}
