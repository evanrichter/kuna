//! (kuna) ELF import markup read out of `PT_DYNAMIC` — the segment-only twin of
//! the section-driven inputs [`crate::loader::elf_plt`] normally uses.
//!
//! ## The gap
//!
//! Every route by which kuna learns an import's name is keyed on the section
//! table: `object`'s `dynamic_relocations()` builds its iterator by scanning the
//! `SectionTable` for `SHT_REL`/`SHT_RELA`, `dynamic_symbols()` reads `.dynsym`
//! as a section, and [`elf_plt`](crate::loader::elf_plt) locates the stubs
//! themselves by `.plt`/`.plt.sec`/`.plt.got` section name. An ELF with no
//! usable section table therefore gets its bytes and none of its import markup,
//! and a call to `puts@plt` renders `(*dat_7f98)()`.
//!
//! Nothing about that information is section-bound: `PT_DYNAMIC` names the
//! symbol table, the string table and both relocation tables by virtual address,
//! which is exactly how the run-time loader finds them. This module reads them
//! that way.
//!
//! ## What it produces
//!
//! [`dynamic_imports`] returns `got_slot_vma → import_name` built from every
//! symbol-bearing entry of `DT_JMPREL` and `DT_RELA`/`DT_REL` — the same map
//! `elf_plt::build_got_name_map` builds from `dynamic_relocations()`, from the
//! same bytes by a different route — plus `DT_PLTGOT`, which is the i386
//! `_GLOBAL_OFFSET_TABLE_` anchor its PIE stub decoder needs.
//!
//! [`exec_segments`] returns the executable `PT_LOAD` windows the stubs live in.
//! The PLT is *not* reconstructed as a range: there is no section name left to
//! find it by, and guessing a sub-range of an executable segment is how a stub
//! gets named off by one entry. The fallback checks are
//! architecture-specific. The x86-64 fallback additionally checks the linker
//! entry layout and excludes known function bodies before naming a stub.
//!
//! Total and non-panicking: a truncated, hostile or simply sectionless-and-static
//! file yields `None`/empty and leaves the caller's behavior unchanged.

use std::collections::HashMap;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;

const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_PLTGOT: u64 = 3;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_SYMENT: u64 = 11;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;

/// The import facts recoverable from the dynamic segment alone.
pub(crate) struct DynImports {
    /// GOT slot VMA → imported symbol name (`@VERSION` stripped), from every
    /// symbol-bearing dynamic relocation.
    pub got_to_name: HashMap<u64, Vec<u8>>,
    /// JUMP_SLOT and anonymous IRELATIVE slots that identify x86-64 PLT linkage.
    /// A nonzero JUMP_SLOT addend marks the indirect jump instruction.
    pub plt_slots: HashMap<u64, u64>,
    /// `DT_PLTGOT` — the GOT base, i.e. `_GLOBAL_OFFSET_TABLE_`. `None` when the
    /// image declares no PLT GOT.
    pub pltgot: Option<u64>,
    /// The TLS descriptor resolver entry and the GOT slot it jumps through.
    pub tlsdesc: Option<(u64, u64)>,
}

/// A parsed ELF header + program-header table, enough to translate a VMA to a
/// file offset. Built by [`Image::parse`]; every accessor is bounds-checked.
struct Image<'a> {
    bytes: &'a [u8],
    is64: bool,
    le: bool,
    /// `(p_type, p_flags, p_offset, p_vaddr, p_filesz)` per program header.
    phdrs: Vec<(u32, u32, u64, u64, u64)>,
}

impl<'a> Image<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
            return None;
        }
        let is64 = match bytes[4] {
            1 => false,
            2 => true,
            _ => return None,
        };
        let le = match bytes[5] {
            1 => true,
            2 => false,
            _ => return None,
        };
        let mut img = Image { bytes, is64, le, phdrs: Vec::new() };
        let (phoff, phentsize, phnum) = if is64 {
            (img.u64at(0x20)?, img.u16at(0x36)? as usize, img.u16at(0x38)? as usize)
        } else {
            (img.u32at(0x1c)? as u64, img.u16at(0x2a)? as usize, img.u16at(0x2c)? as usize)
        };
        if phentsize < if is64 { 56 } else { 32 } {
            return None;
        }
        for i in 0..phnum {
            let ph = (phoff as usize).checked_add(i.checked_mul(phentsize)?)?;
            let p_type = img.u32at(ph)?;
            let (flags, off, vaddr, filesz) = if is64 {
                (img.u32at(ph + 4)?, img.u64at(ph + 8)?, img.u64at(ph + 0x10)?, img.u64at(ph + 0x20)?)
            } else {
                (
                    img.u32at(ph + 24)?,
                    img.u32at(ph + 4)? as u64,
                    img.u32at(ph + 8)? as u64,
                    img.u32at(ph + 16)? as u64,
                )
            };
            img.phdrs.push((p_type, flags, off, vaddr, filesz));
        }
        Some(img)
    }

    fn u16at(&self, o: usize) -> Option<u16> {
        let b: [u8; 2] = self.bytes.get(o..o + 2)?.try_into().ok()?;
        Some(if self.le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
    }

    fn u32at(&self, o: usize) -> Option<u32> {
        let b: [u8; 4] = self.bytes.get(o..o + 4)?.try_into().ok()?;
        Some(if self.le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
    }

    fn u64at(&self, o: usize) -> Option<u64> {
        let b: [u8; 8] = self.bytes.get(o..o + 8)?.try_into().ok()?;
        Some(if self.le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) })
    }

    /// Pointer-width word (`Elf32_Addr`/`Elf64_Addr`) at a file offset.
    fn wordat(&self, o: usize) -> Option<u64> {
        if self.is64 {
            self.u64at(o)
        } else {
            self.u32at(o).map(u64::from)
        }
    }

    /// File offset of a virtual address, per the `PT_LOAD` map. `None` when no
    /// loadable segment has that address backed by file bytes.
    fn off_of(&self, vma: u64) -> Option<usize> {
        for &(p_type, _, off, vaddr, filesz) in &self.phdrs {
            if p_type != PT_LOAD || filesz == 0 {
                continue;
            }
            if vma >= vaddr && vma - vaddr < filesz {
                return usize::try_from(off.checked_add(vma - vaddr)?).ok();
            }
        }
        None
    }

    /// The NUL-terminated string at `vma`, capped at 4 KiB.
    fn cstr_at(&self, vma: u64) -> Option<&'a [u8]> {
        let off = self.off_of(vma)?;
        let tail = self.bytes.get(off..)?;
        bounded_name(tail)
    }
}

fn bounded_name(tail: &[u8]) -> Option<&[u8]> {
    let end = memchr::memchr(0, &tail[..tail.len().min(4096)])?;
    Some(&tail[..end])
}

/// Executable `PT_LOAD` windows as `(vma, file bytes)`, in program-header order.
///
/// Empty for a non-ELF or header-truncated input. `p_memsz` beyond `p_filesz` is
/// zero-fill, so only the file-backed part is returned — a stub decoder has
/// nothing to read past it.
pub(crate) fn exec_segments(bytes: &[u8]) -> Vec<(u64, &[u8])> {
    let Some(img) = Image::parse(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &(p_type, flags, off, vaddr, filesz) in &img.phdrs {
        if p_type != PT_LOAD || flags & PF_X == 0 || filesz == 0 {
            continue;
        }
        let (Ok(off), Ok(filesz)) = (usize::try_from(off), usize::try_from(filesz)) else {
            continue;
        };
        if let Some(data) = bytes.get(off..off.saturating_add(filesz)) {
            out.push((vaddr, data));
        }
    }
    out
}

/// Read the dynamic segment's import markup: `got_slot → name` plus `DT_PLTGOT`.
///
/// `None` when the file is not an ELF, has no `PT_DYNAMIC`, or names no symbol
/// and string table (a statically linked image). An empty `got_to_name` on a
/// present dynamic segment is a legitimate answer — the image imports nothing.
pub(crate) fn dynamic_imports(bytes: &[u8]) -> Option<DynImports> {
    let img = Image::parse(bytes)?;
    let tags = dynamic_tags(&img)?;

    let get = |t: u64| tags.iter().rev().find(|&&(tag, _)| tag == t).map(|&(_, v)| v);
    let pltgot = get(DT_PLTGOT);
    let tlsdesc = get(object::elf::DT_TLSDESC_PLT as u64).zip(get(object::elf::DT_TLSDESC_GOT as u64));
    let mut plt_slots = HashMap::new();
    let (Some(symtab), Some(strtab)) = (get(DT_SYMTAB), get(DT_STRTAB)) else {
        return Some(DynImports { got_to_name: HashMap::new(), plt_slots, pltgot, tlsdesc });
    };
    // `DT_SYMENT` is mandatory alongside `DT_SYMTAB`, and an image that omits it or
    // declares a stride shorter than the symbol it strides over is not readable at
    // all; the ABI size is the only defensible reading.
    let abi_syment = if img.is64 { 24 } else { 16 };
    let syment = get(DT_SYMENT).filter(|&s| s >= abi_syment).unwrap_or(abi_syment);

    let mut got_to_name: HashMap<u64, Vec<u8>> = HashMap::new();
    let x86 = img.u16at(18) == Some(object::elf::EM_X86_64);
    visit_relocations(&img, &get, |_, r_offset, r_info, addend| {
        let sym = if img.is64 { r_info >> 32 } else { r_info >> 8 };
        let kind = if img.is64 { r_info as u32 } else { u32::from(r_info as u8) };
        if x86 {
            match (kind, sym) {
                (object::elf::R_X86_64_IRELATIVE, 0) => { plt_slots.insert(r_offset, 0); }
                (object::elf::R_X86_64_JUMP_SLOT, 1..) => { plt_slots.insert(r_offset, addend); }
                _ => {}
            }
        }
        if sym == 0 {
            return;
        }
        let Some(st_off) =
            sym.checked_mul(syment).and_then(|d| symtab.checked_add(d)).and_then(|v| img.off_of(v))
        else {
            return;
        };
        let Some(st_name) = img.u32at(st_off) else {
            return;
        };
        if st_name == 0 {
            return;
        }
        let Some(name) = strtab.checked_add(u64::from(st_name)).and_then(|v| img.cstr_at(v)) else {
            return;
        };
        if name.is_empty() {
            return;
        }
        got_to_name.entry(r_offset).or_insert_with(|| super::elf_plt::strip_version(name));

    });
    Some(DynImports { got_to_name, plt_slots, pltgot, tlsdesc })
}

/// Shared REL/RELA traversal for symbol naming and import binding.
fn visit_relocations(img: &Image, get: &impl Fn(u64) -> Option<u64>, mut visit: impl FnMut(usize, u64, u64, u64)) {
    // `DT_JMPREL` is read first because its `JUMP_SLOT` entries are the stub
    // targets and `DT_RELA`/`DT_REL` may cover the same slots in a `-z now` image
    // whose linker folded the two tables.  `DT_PLTREL` says which of the two entry
    // layouts it uses and is mandatory beside it; guessing reads an `r_offset` out
    // of the middle of a different field, so an image without it is skipped.
    let jmprel = match get(DT_PLTREL) {
        Some(DT_RELA) => (get(DT_JMPREL), get(DT_PLTRELSZ), true),
        Some(DT_REL) => (get(DT_JMPREL), get(DT_PLTRELSZ), false),
        _ => (None, None, true),
    };
    for (base, size, rela) in
        [jmprel, (get(DT_RELA), get(DT_RELASZ), true), (get(DT_REL), get(DT_RELSZ), false)]
    {
        let (Some(base), Some(size)) = (base, size) else {
            continue;
        };
        visit_reloc_table(img, base, size, rela, &mut visit);
    }

}

/// The `(d_tag, d_un)` pairs of the `PT_DYNAMIC` segment, up to `DT_NULL`.
fn dynamic_tags(img: &Image) -> Option<Vec<(u64, u64)>> {
    let (_, _, off, _, filesz) = *img.phdrs.iter().find(|&&(t, ..)| t == PT_DYNAMIC)?;
    let off = usize::try_from(off).ok()?;
    let filesz = usize::try_from(filesz).ok()?;
    let entsz = if img.is64 { 16 } else { 8 };
    let mut out = Vec::new();
    let mut at = off;
    while at + entsz <= off.checked_add(filesz)? && at + entsz <= img.bytes.len() {
        let tag = img.wordat(at)?;
        let val = img.wordat(at + entsz / 2)?;
        if tag == DT_NULL {
            break;
        }
        out.push((tag, val));
        at += entsz;
    }
    Some(out)
}

/// Visit each complete relocation's file offset, slot, info and explicit addend.
fn visit_reloc_table(img: &Image, base: u64, size: u64, rela: bool, visit: &mut impl FnMut(usize, u64, u64, u64)) {
    let entsz: u64 = match (img.is64, rela) {
        (true, true) => 24,
        (true, false) => 16,
        (false, true) => 12,
        (false, false) => 8,
    };
    let n = size / entsz;
    // A corrupt `DT_*SZ` must not turn into an unbounded walk; no real table has
    // more entries than the file has bytes to hold them.
    let n = n.min(img.bytes.len() as u64 / entsz.max(1));
    for i in 0..n {
        let Some(off) = i.checked_mul(entsz).and_then(|d| base.checked_add(d)).and_then(|v| img.off_of(v))
        else {
            return;
        };
        let (Some(r_offset), Some(r_info)) =
            (img.wordat(off), img.wordat(off + if img.is64 { 8 } else { 4 }))
        else {
            return;
        };
        let addend = if rela {
            let Some(value) = img.wordat(off + if img.is64 {16} else {8}) else { return };
            value
        } else { 0 };
        visit(off, r_offset, r_info, addend);
    }
}

mod bindings;
pub(crate) use bindings::{bindings, Bindings};

/// One dynamic symbol read directly from `PT_DYNAMIC` (`DT_SYMTAB` + `DT_STRTAB`).
pub(crate) struct PtDynSym<'a> {
    pub index: usize,
    pub addr: u64,
    pub st_info: u8,
    pub st_shndx: u16,
    pub name: &'a [u8],
}

impl PtDynSym<'_> {
    pub(crate) fn st_type(&self) -> u8 {
        self.st_info & 0xf
    }

    pub(crate) fn is_undefined(&self) -> bool {
        self.st_shndx == object::elf::SHN_UNDEF
    }
}

/// Tail of the file-backed `PT_LOAD` segment containing `vma`.
pub(crate) fn load_tail_at<'a>(file: &object::File<'a>, vma: u64) -> Option<&'a [u8]> {
    match file {
        object::File::Elf32(elf) => elf_load_tail_at(elf, vma, false),
        object::File::Elf64(elf) => elf_load_tail_at(elf, vma, false),
        _ => None,
    }
}

/// Tail of the file-backed `PF_X` `PT_LOAD` segment containing `vma`.
pub(crate) fn exec_load_tail_at<'a>(file: &object::File<'a>, vma: u64) -> Option<&'a [u8]> {
    match file {
        object::File::Elf32(elf) => elf_load_tail_at(elf, vma, true),
        object::File::Elf64(elf) => elf_load_tail_at(elf, vma, true),
        _ => None,
    }
}

fn elf_load_tail_at<'a, Elf: object::read::elf::FileHeader>(
    elf: &object::read::elf::ElfFile<'a, Elf, &'a [u8]>,
    vma: u64,
    exec_only: bool,
) -> Option<&'a [u8]> {
    use object::read::elf::ProgramHeader;
    let endian = elf.endian();
    for ph in elf.elf_program_headers() {
        if ph.p_type(endian) != object::elf::PT_LOAD {
            continue;
        }
        if exec_only && ph.p_flags(endian) & object::elf::PF_X == 0 {
            continue;
        }
        let start: u64 = ph.p_vaddr(endian).into();
        let Ok(data) = ph.data(endian, elf.data()) else {
            continue;
        };
        let Some(off) = vma.checked_sub(start) else {
            continue;
        };
        let Ok(off) = usize::try_from(off) else {
            continue;
        };
        if off < data.len() {
            return Some(&data[off..]);
        }
    }
    None
}

/// Dynamic symbols read directly from `PT_DYNAMIC` (`DT_SYMTAB`, `DT_STRTAB`,
/// bounded by `DT_MIPS_SYMTABNO`, `DT_HASH`, or `DT_GNU_HASH`).
pub(crate) fn dynamic_symbols<'a>(file: &object::File<'a>) -> Vec<PtDynSym<'a>> {
    match file {
        object::File::Elf32(elf) => elf_dynamic_symbols(elf),
        object::File::Elf64(elf) => elf_dynamic_symbols(elf),
        _ => Vec::new(),
    }
}

fn elf_dynamic_symbols<'a, Elf: object::read::elf::FileHeader<Endian = object::Endianness>>(
    elf: &object::read::elf::ElfFile<'a, Elf, &'a [u8]>,
) -> Vec<PtDynSym<'a>> {
    use object::elf;
    use object::read::elf::{Dyn, GnuHashTable, HashTable, ProgramHeader, Sym};
    use object::ReadRef;

    const DT_MIPS_SYMTABNO: u64 = 0x7000_0011;

    let endian = elf.endian();
    let Some(entries) = elf
        .elf_program_headers()
        .iter()
        .find_map(|ph| ph.dynamic(endian, elf.data()).ok().flatten())
    else {
        return Vec::new();
    };
    let mut symtab = None;
    let mut strtab = None;
    let mut strsz = None;
    let mut syment = None;
    let mut mips_symtabno = None;
    let mut hash_vma = None;
    let mut gnu_hash_vma = None;
    for d in entries {
        let tag = d.tag(endian) as u64;
        if tag == DT_NULL {
            break;
        }
        let val = d.val(endian);
        match tag {
            DT_SYMTAB => symtab = Some(val),
            DT_STRTAB => strtab = Some(val),
            t if t == elf::DT_STRSZ as u64 => strsz = Some(val),
            DT_SYMENT => syment = Some(val),
            DT_MIPS_SYMTABNO => mips_symtabno = Some(val),
            t if t == elf::DT_HASH as u64 => hash_vma = Some(val),
            t if t == elf::DT_GNU_HASH as u64 => gnu_hash_vma = Some(val),
            _ => {}
        }
    }
    let (Some(symtab), Some(strtab)) = (symtab, strtab) else {
        return Vec::new();
    };
    let sym_size = std::mem::size_of::<Elf::Sym>();
    if syment.is_some_and(|s| s != sym_size as u64) {
        return Vec::new();
    }
    let Some(sym_tail) = elf_load_tail_at(elf, symtab, false) else {
        return Vec::new();
    };
    let Some(str_tail) = elf_load_tail_at(elf, strtab, false) else {
        return Vec::new();
    };
    let strings = match strsz.and_then(|n| usize::try_from(n).ok()) {
        Some(n) if n <= str_tail.len() => &str_tail[..n],
        _ => str_tail,
    };
    let count: u64 = mips_symtabno
        .or_else(|| {
            let bytes = elf_load_tail_at(elf, hash_vma?, false)?;
            Some(u64::from(HashTable::<Elf>::parse(endian, bytes).ok()?.symbol_table_length()))
        })
        .or_else(|| {
            let bytes = elf_load_tail_at(elf, gnu_hash_vma?, false)?;
            let hash = GnuHashTable::<Elf>::parse(endian, bytes).ok()?;
            let max_words = u32::try_from(bytes.len() / 4).ok()?;
            hash.symbol_base().checked_add(max_words)?;
            Some(u64::from(hash.symbol_table_length(endian)?))
        })
        .unwrap_or(0);
    let max_count = sym_tail.len() / sym_size;
    let count = usize::try_from(count).unwrap_or(max_count).min(max_count);
    let Ok(syms) = sym_tail.read_slice_at::<Elf::Sym>(0, count) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(syms.len());
    for (index, sym) in syms.iter().enumerate() {
        let name_off = sym.st_name(endian) as usize;
        let name = strings
            .get(name_off..)
            .and_then(bounded_name)
            .unwrap_or(&[]);
        out.push(PtDynSym {
            index,
            addr: sym.st_value(endian).into(),
            st_info: sym.st_info(),
            st_shndx: sym.st_shndx(endian),
            name,
        });
    }
    out
}

/// Sorted, deduplicated relocation slot VMAs from `PT_DYNAMIC` (`DT_JMPREL`,
/// `DT_RELA`, `DT_REL`).
pub(crate) fn dynamic_reloc_slots(file: &object::File<'_>) -> Vec<u64> {
    let bytes = match file {
        object::File::Elf32(elf) => elf.data(),
        object::File::Elf64(elf) => elf.data(),
        _ => return Vec::new(),
    };
    let Some(img) = Image::parse(bytes) else {
        return Vec::new();
    };
    let Some(tags) = dynamic_tags(&img) else {
        return Vec::new();
    };
    let get = |t: u64| tags.iter().rev().find(|&&(tag, _)| tag == t).map(|&(_, v)| v);
    let mut slots = Vec::new();
    visit_relocations(&img, &get, |_, r_offset, _, _| {
        slots.push(r_offset);
    });
    slots.sort_unstable();
    slots.dedup();
    slots
}

#[cfg(test)]
mod tests;
