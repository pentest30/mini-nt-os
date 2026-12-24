//! Les ports de la carte VMware SVGA II (VirtualBox, QEMU, VMware) : un
//! registre d'index et un registre de valeur, dans la barre
//! d'entrées-sorties de la carte, lus et écrits par mots de 32 bits. Ce que
//! disent les registres est dans le pilote `drivers/video/vmsvga`.
//!
//! # IRQL
//! Tout niveau : l'hyperviseur traite l'accès avant de rendre la main. La
//! paire index et valeur demande un seul appelant à la fois.

/// Écrit `value` au port `port`.
///
/// # Safety
/// `port` est un port de la carte (sa barre d'entrées-sorties). La carte peut
/// lire et écrire la mémoire que l'écriture lui désigne (un tampon de
/// commandes) pendant l'appel : l'appelant ne s'y réserve rien d'autre.
///
/// # IRQL
/// Tout niveau.
pub unsafe fn write_port(port: u16, value: u32) {
    #[cfg(target_os = "none")]
    {
        // Sans `nomem` : la carte lit la mémoire pendant le `out`, qui est donc
        // une barrière pour le compilateur.
        // SAFETY: contrat ci-dessus.
        unsafe { core::arch::asm!("out dx, eax", in("dx") port, in("eax") value, options(nostack, preserves_flags)) };
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (port, value);
    }
}

/// Le mot de 32 bits du port `port` (0 sur l'hôte).
///
/// # Safety
/// `port` est un port de la carte (sa barre d'entrées-sorties).
///
/// # IRQL
/// Tout niveau.
pub unsafe fn read_port(port: u16) -> u32 {
    #[cfg(target_os = "none")]
    {
        let value: u32;
        // SAFETY: contrat ci-dessus.
        unsafe { core::arch::asm!("in eax, dx", in("dx") port, out("eax") value, options(nostack, preserves_flags)) };
        value
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = port;
        0
    }
}
