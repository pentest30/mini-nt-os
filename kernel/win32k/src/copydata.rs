//! WM_COPYDATA vers un autre thread : les données que désigne le
//! COPYDATASTRUCT de l'envoyeur, copiées, puis données à la procédure du
//! destinataire dans sa mémoire (`MMS_SIZE_SPECIAL` et `MMS_FLAG_READ` de
//! `win32ss/user/ntuser/message.c` de ReactOS, comme spécification).
//!
//! L'envoyeur copie tout au moment de l'envoi ([`CopyData::capture`]) :
//! `SendMessageTimeout` peut revenir avant que le destinataire lise, et
//! `user32` rend alors sa mémoire, même entre deux threads d'un processus.
//! La copie voyage avec le message ([`crate::sent::SentMessage`]) et part
//! avec lui, quoi qu'il devienne : retiré à l'échéance, rendu parce que la
//! fenêtre est détruite ou que le thread a fini, ou traité.
//!
//! Le destinataire la reçoit dans un bloc que le noyau prend dans son
//! processus le temps de sa procédure ([`ClientBlock`]) : le COPYDATASTRUCT,
//! puis ses données, la disposition que `user32` donne à ce message chez
//! l'envoyeur et attend chez le destinataire. Les tampons du noyau
//! ([`crate::window::LParam::Buffer`]) passent par la pile du destinataire,
//! qui ne grandit que d'une page à la fois, par sa garde : elle n'a pas de
//! place pour des données de plusieurs pages.
//!
//! La procédure peut écrire dans son bloc ; rien n'en revient à l'envoyeur.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;

use abi::ntstatus::{NtStatus, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY};
use abi::user::CopyDataStruct32;
use mm::vad::PageProtect;
use mm::virtual_alloc::{AllocType, FreeType};
use ob::Object;

/// Les données d'un WM_COPYDATA au plus, comme celles d'un format du
/// presse-papiers. Windows n'a pas de telle borne ; ici, un programme prend
/// la mémoire du noyau le temps de l'envoi.
pub const MAX_COPY_DATA: usize = crate::clipboard::MAX_DATA;

/// Octets du COPYDATASTRUCT devant ses données.
const HEADER: usize = size_of::<CopyDataStruct32>();

/// Un WM_COPYDATA en route : le COPYDATASTRUCT et ses données, d'un seul
/// tenant, tels que le destinataire les aura. `lpData` attend de savoir où.
#[derive(Debug, PartialEq, Eq)]
pub struct CopyData {
    block: Vec<u8>,
}

impl CopyData {
    /// Le COPYDATASTRUCT en `at` et les données qu'il désigne, lus par `read`
    /// (`ke::usermem::copy_from_user`, dans le processus de l'envoyeur).
    ///
    /// # Errors
    /// `STATUS_NO_MEMORY` au-delà de [`MAX_COPY_DATA`], ou sans la place de la
    /// copie du noyau et de celle du destinataire ; l'erreur de `read`.
    ///
    /// # IRQL
    /// Celui de `read` : PASSIVE_LEVEL.
    pub fn capture(at: u32, read: impl Fn(&mut [u8], u64) -> Result<(), NtStatus>) -> Result<Self, NtStatus> {
        let mut header = [0u8; HEADER];
        read(&mut header, u64::from(at))?;
        let sent = CopyDataStruct32::from_bytes(&header);
        let length = sent.length as usize;
        if length > MAX_COPY_DATA {
            return Err(STATUS_NO_MEMORY);
        }
        let size = HEADER + length;
        let mut block = Vec::new();
        if !crate::gdi::tiles::room_for(2 * size as u64) || block.try_reserve_exact(size).is_err() {
            return Err(STATUS_NO_MEMORY);
        }
        block.extend_from_slice(&header);
        block.resize(size, 0);
        if length != 0 {
            read(&mut block[HEADER..], u64::from(sent.pointer))?;
        }
        Ok(Self { block })
    }

    /// Les octets du bloc en `base` chez le destinataire : `lpData` y désigne
    /// les données, juste après le COPYDATASTRUCT.
    fn at(mut self, base: u32) -> Vec<u8> {
        let pointer = base.wrapping_add(HEADER as u32);
        self.block[HEADER - size_of::<u32>()..HEADER].copy_from_slice(&pointer.to_le_bytes());
        self.block
    }
}

/// Un [`CopyData`] dans la mémoire du processus d'un destinataire, qui la
/// reprend quand il part : la procédure revenue, ou son thread fini.
pub struct ClientBlock {
    process: Arc<Object<ps::EProcess>>,
    base: u32,
}

impl ClientBlock {
    /// Un bloc pour `copy` dans le processus du thread courant.
    ///
    /// # Errors
    /// Hors d'un thread de Ps ; ceux de l'allocation (`STATUS_NO_MEMORY`) et
    /// de l'écriture.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, sans rien tenir.
    pub fn new(copy: CopyData) -> Result<Self, NtStatus> {
        let process = ps::ethread::current_thread().ok_or(STATUS_INVALID_PARAMETER)?.process().clone();
        let size = copy.block.len() as u64;
        let commit = AllocType::MEM_RESERVE | AllocType::MEM_COMMIT;
        let base = process.with_space(|space| space.allocate(0, size, commit, PageProtect::READWRITE))??;
        let block = Self { process, base: base as u32 };
        ke::usermem::copy_to_user(base, &copy.at(block.base))?;
        Ok(block)
    }

    /// Le `lParam` de la procédure : l'adresse du COPYDATASTRUCT.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn address(&self) -> u32 {
        self.base
    }
}

impl Drop for ClientBlock {
    fn drop(&mut self) {
        // It fails only if the process freed the block itself, or is over,
        // its memory with it.
        let _ = self.process.with_space(|space| space.free(u64::from(self.base), 0, FreeType::MEM_RELEASE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ntstatus::STATUS_ACCESS_VIOLATION;
    use alloc::vec;

    /// The sender's memory: `bytes` at `0x1000`, nothing elsewhere.
    fn memory(bytes: &[u8]) -> impl Fn(&mut [u8], u64) -> Result<(), NtStatus> + '_ {
        move |to, from| {
            let at = from.checked_sub(0x1000).ok_or(STATUS_ACCESS_VIOLATION)? as usize;
            let end = at.checked_add(to.len()).ok_or(STATUS_ACCESS_VIOLATION)?;
            to.copy_from_slice(bytes.get(at..end).ok_or(STATUS_ACCESS_VIOLATION)?);
            Ok(())
        }
    }

    fn header(data: u32, length: u32, pointer: u32) -> Vec<u8> {
        CopyDataStruct32 { data, length, pointer }.as_bytes().to_vec()
    }

    #[test]
    fn the_recipient_gets_the_data_right_after_their_structure() {
        // The data elsewhere in the sender's memory, not after the structure.
        let mut sender = header(7, 5, 0x1010);
        sender.extend_from_slice(b"----hello, and more");
        let copy = CopyData::capture(0x1000, memory(&sender)).expect("captured");
        let mut wanted = header(7, 5, 0x0040_000C);
        wanted.extend_from_slice(b"hello");
        assert_eq!(copy.at(0x0040_0000), wanted, "lpData designates the recipient's copy");
    }

    #[test]
    fn no_data_need_no_pointer() {
        let copy = CopyData::capture(0x1000, memory(&header(9, 0, 0))).expect("dwData alone");
        assert_eq!(copy.at(0x2_0000), header(9, 0, 0x2_000C));
    }

    #[test]
    fn what_the_sender_cannot_read_is_not_sent() {
        let sender = header(7, 5, 0x1008);
        assert_eq!(CopyData::capture(0x0FFC, memory(&sender)), Err(STATUS_ACCESS_VIOLATION), "the structure");
        assert_eq!(CopyData::capture(0x1000, memory(&sender)), Err(STATUS_ACCESS_VIOLATION), "the end of the data");
        let nowhere = header(7, 5, 0);
        assert_eq!(CopyData::capture(0x1000, memory(&nowhere)), Err(STATUS_ACCESS_VIOLATION), "lpData NULL");
    }

    #[test]
    fn a_length_over_the_bound_is_refused_before_the_data_are_read() {
        for length in [MAX_COPY_DATA as u32 + 1, u32::MAX] {
            let sender = header(7, length, 0x1000);
            let read = |to: &mut [u8], from: u64| {
                assert_eq!(to.len(), HEADER, "only the structure is read");
                memory(&sender)(to, from)
            };
            assert_eq!(CopyData::capture(0x1000, read), Err(STATUS_NO_MEMORY));
        }
    }

    #[test]
    fn the_copy_is_the_messages_own() {
        let mut sender = header(1, 3, 0x100C);
        sender.extend_from_slice(b"abc");
        let copy = CopyData::capture(0x1000, memory(&sender)).expect("captured");
        sender[HEADER..].copy_from_slice(b"xyz");
        assert_eq!(copy.at(0)[HEADER..], vec![b'a', b'b', b'c']);
    }
}
