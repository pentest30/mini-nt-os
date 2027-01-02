//! `gopfb` (02 §7.2, §10) : le pilote d'affichage du framebuffer UEFI (GOP),
//! que le chargeur trouve et décrit (`abi::FramebufferInfo`). Son mode est
//! celui que le micrologiciel a choisi, et il n'en change pas : sur le VGA de
//! QEMU et de VirtualBox, c'est `bochs-dispi` qui sait le faire, et le noyau
//! le préfère. Ses pixels ont 32 bits, dans l'ordre que GOP annonce.
//!
//! Il implémente le pilote d'affichage de win32k
//! (`win32k::display::DisplayDriver`). Le moteur DIB dessine dans une image de
//! l'écran en mémoire, et ce qu'il y change part aussitôt vers le framebuffer, ligne
//! par ligne ([`GopFramebuffer::with_surface`]) : lire la mémoire d'une vraie carte
//! prend des centaines de fois plus de temps que lire la mémoire du PC, et GDI relit
//! l'écran à chaque défilement, à chaque mélange et sous le pointeur. Le framebuffer
//! lui-même est projeté de sorte que ses écritures se groupent
//! (`mm::io_space::map_screen`).
//!
//! Quand win32k prend l'écran, la console de démarrage (`hal::fb`) cesse d'y écrire ;
//! elle reprend l'écran pour un écran d'arrêt (STOP).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use abi::{FramebufferInfo, PixelFormat};
use hal::sync::KSpinLock;
use hal::timer::precise_time;
use win32k::display::{DisplayDriver, Mode};
use win32k::gdi::dib::{Bitmap, PixelLayout, Touched};

/// Le framebuffer UEFI.
pub struct GopFramebuffer {
    /// L'adresse noyau de son premier pixel.
    base: usize,
    layout: PixelLayout,
    width: u32,
    height: u32,
    /// Le pas d'une ligne, en pixels.
    stride: u32,
    screen: KSpinLock<Screen>,
}

/// L'écran tel que GDI le voit.
struct Screen {
    /// Ses lignes, sans rien entre elles.
    pixels: Vec<u32>,
    touched: Touched,
}

impl GopFramebuffer {
    /// Le pilote du framebuffer `info`, vu en `pixels` ; `None` sans framebuffer ou
    /// pour un format de pixel inconnu.
    ///
    /// # Safety
    /// Les `stride × height` pixels du framebuffer sont projetés en `pixels` pour
    /// toute la vie du système, et seuls ce pilote et la console de démarrage y
    /// écrivent.
    pub unsafe fn new(info: &FramebufferInfo, pixels: *mut u32) -> Option<Self> {
        if !info.is_valid() || info.stride < info.width {
            return None;
        }
        let layout = match info.format {
            PixelFormat::Bgr => PixelLayout::Bgrx,
            PixelFormat::Rgb => PixelLayout::Rgbx,
            PixelFormat::Unknown => return None,
        };
        let (width, height) = (info.width, info.height);
        let screen = Screen { pixels: vec![0; width as usize * height as usize], touched: Touched::new(height) };
        let screen = KSpinLock::new(screen);
        Some(Self { base: pixels as usize, layout, width, height, stride: info.stride, screen })
    }

    /// Écrit `pixels` sur la ligne `y` du framebuffer, à partir de la colonne `x` :
    /// tous sur l'écran.
    fn send(&self, x: u32, y: u32, pixels: &[u32]) {
        debug_assert!(y < self.height && x as usize + pixels.len() <= self.width as usize);
        let at = y as usize * self.stride as usize + x as usize;
        // SAFETY: `new`'s contract: the framebuffer's pixels are mapped at `base` for
        // good, these among them; the memory of the card is not that of `pixels`.
        unsafe { core::ptr::copy_nonoverlapping(pixels.as_ptr(), (self.base as *mut u32).add(at), pixels.len()) };
    }
}

/// Les écritures groupées sont finies : sans cela, les dernières peuvent attendre.
fn finish_writes() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: a store fence; every x86-64 processor has it.
    unsafe {
        core::arch::x86_64::_mm_sfence();
    }
}

impl DisplayDriver for GopFramebuffer {
    fn mode(&self) -> Mode {
        Mode { width: self.width, height: self.height, layout: self.layout }
    }

    fn description(&self) -> &str {
        "UEFI framebuffer (GOP)"
    }

    fn with_surface(&self, draw: &mut dyn FnMut(&mut Bitmap<'_>)) {
        let mut screen = self.screen.lock();
        let Screen { pixels, touched } = &mut *screen;
        let bitmap = Bitmap::new(pixels, self.width, self.height, self.width, self.layout);
        draw(&mut bitmap.expect("the image of the screen holds its rows").noting(touched));
        touched.take(|y, Range { start, end }| {
            let line = y as usize * self.width as usize;
            self.send(start, y, &pixels[line + start as usize..line + end as usize]);
        });
        finish_writes();
    }

    /// L'écran montre l'image de GDI, encore noire ; le temps que cela prend dit la
    /// vitesse de la carte.
    fn acquire(&self) {
        hal::fb::set_exclusive(true);
        let screen = self.screen.lock();
        let before = precise_time();
        for (y, line) in (0..).zip(screen.pixels.chunks_exact(self.width as usize)) {
            self.send(0, y, line);
        }
        finish_writes();
        let microseconds = precise_time().saturating_sub(before) / 10;
        drop(screen);
        log::info!("gopfb: {}x{} written in {microseconds} us", self.width, self.height);
    }
}
