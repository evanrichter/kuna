//! (kuna `seededentry`) Function entries a caller declares before the analysis
//! commit, so discovery starts from them, and the removal of a function.
//!
//! A declaration alone ([`ConsoleProgram::declare_function`]) lists a function
//! but starts no discovery: the object walk's roots are the load-time oracles,
//! and a headerless image's call sweep seeds only from the load map's entries.
//! A seeded entry is both. On 32-bit ARM it also carries its decode mode, since
//! the decompiler reads `TMode` per address and nothing carries it along flow.

use super::*;

use kuna_analysis::listing::kuna_entrythumbflow::{context_runs, entry_mode_flow};
use kuna_analysis::pass::ContextPaint;

/// `(start, end, value)` runs of `TMode`.
type ModeRuns = Vec<(u64, u64, u32)>;

/// One entry [`ConsoleProgram::seed_function`] seeded.
#[derive(Debug, Clone)]
pub(super) struct SeededFunction {
    vma: u64,
    /// The `TMode` paints of its mode walk; empty when it stated no mode.
    paints: Vec<ContextPaint>,
    /// The `TMode` runs those paints covered before they were made.
    prior: ModeRuns,
}

impl ConsoleProgram {
    /// Declare a function at `addr`, as [`Self::declare_function`] does with no
    /// name and no extent, and make it a starting point of the discovery
    /// [`Self::commit_pending_analysis`] runs: a root of the object walk, and a
    /// seed of a headerless image's call sweep.
    ///
    /// On 32-bit ARM, `isa` states the entry's mode. The code reachable from
    /// the entry by fall-through, direct branches and mode-keeping `bl` calls
    /// (not `blx`) is painted in that mode at once, so discovery decodes it so,
    /// and again at the end of the commit, after a headerless image's
    /// whole-image mode is replayed. `None`, or a language with no `TMode`,
    /// paints nothing. Seeded after the commit, the entry is declared and
    /// painted but starts no discovery.
    pub fn seed_function(&mut self, addr: Address, isa: Option<ArmIsa>) -> KunaResult<String> {
        let name = self.declare_function(addr.clone(), None, 0)?;
        let vma = self.thumb_normalized(addr.get_offset());
        self.unseed(vma)?;
        let (paints, prior) = match isa {
            Some(isa) => self.mode_walk(vma, isa)?,
            None => (Vec::new(), Vec::new()),
        };
        self.paint(&paints)?;
        self.seeded_functions.push(SeededFunction { vma, paints, prior });
        let roots = &mut self.arch_mut().kuna_seeded_entries;
        if let Err(at) = roots.binary_search(&vma) {
            roots.insert(at, vma);
        }
        Ok(name)
    }

    /// Remove the function entered at `vma`: its symbol, every inventory name
    /// at the entry, and what [`Self::declare_function`] and
    /// [`Self::seed_function`] recorded for it, so the function before it
    /// reaches as far as if `vma` were no entry. A seeded mode is undone.
    /// Answers whether a function was there.
    pub fn remove_function(&mut self, vma: u64) -> KunaResult<bool> {
        let _load = self.arch().load_scope();
        let vma = self.thumb_normalized(vma);
        let Some(space) = self.arch().manage().get_default_code_space().cloned() else {
            return Ok(false);
        };
        let addr = Address::new(space, vma);
        let mut found = false;
        while let Some((sid, _)) = self.arch().symboltab.find_function_across_scopes(&addr) {
            self.arch_mut().symboltab.remove_symbol(sid);
            found = true;
        }
        let records: Vec<(String, Address)> = self
            .symbols
            .iter()
            .filter(|s| s.addr.get_space().is_some())
            .filter(|s| self.thumb_normalized(s.addr.get_offset()) == vma)
            .map(|s| (s.name.clone(), s.addr.clone()))
            .collect();
        found |= !records.is_empty();
        for (name, at) in &records {
            self.symbols.remove_name_at(name, at);
        }
        let anonymous = self.anonymous_entries.len();
        let normalize = |entry: u64| self.thumb_normalized(entry);
        let kept: Vec<(u64, u64)> = self
            .anonymous_entries
            .iter()
            .copied()
            .filter(|&(entry, _)| normalize(entry) != vma)
            .collect();
        self.anonymous_entries = kept;
        if self.anonymous_entries.len() != anonymous {
            found = true;
            self.anonymous_symbols.take();
        }
        self.loader_aliases.remove(&vma);
        if let Ok(at) = self.loader_function_entries.binary_search(&vma) {
            self.loader_function_entries.remove(at);
        }
        found |= self.declared_entries.remove(&vma);
        self.declared_extents.remove(&vma);
        self.declared_bytes.remove(&vma);
        self.declared_names.remove(&vma);
        self.declared_revision = next_revision();
        self.unseed(vma)?;
        let roots = &mut self.arch_mut().kuna_seeded_entries;
        if let Ok(at) = roots.binary_search(&vma) {
            roots.remove(at);
        }
        self.callwide_changed();
        Ok(found)
    }

    /// Every seeded entry's mode paints, for the commit to replay last.
    pub(super) fn seeded_paints(&self) -> Vec<ContextPaint> {
        self.seeded_functions.iter().flat_map(|seed| seed.paints.iter().cloned()).collect()
    }

    /// Forget the seed at `vma`, putting back the mode its paints covered, then
    /// the paints of every other seed, which may share those bytes.
    fn unseed(&mut self, vma: u64) -> KunaResult<()> {
        let Some(at) = self.seeded_functions.iter().position(|seed| seed.vma == vma) else {
            return Ok(());
        };
        let seed = self.seeded_functions.remove(at);
        if seed.paints.is_empty() {
            return Ok(());
        }
        let prior: Vec<ContextPaint> = seed
            .prior
            .iter()
            .map(|&(addr, end, value)| ContextPaint { addr, end: Some(end), var: "TMode", value })
            .collect();
        self.paint(&prior)?;
        self.paint(&self.seeded_paints())
    }

    /// The mode walk from `vma` in `isa` over the image's executable sections:
    /// its paints, and the `TMode` runs they cover now.
    fn mode_walk(&self, vma: u64, isa: ArmIsa) -> KunaResult<(Vec<ContextPaint>, ModeRuns)> {
        let Some(code_space) = self.arch().manage().get_default_code_space().cloned() else {
            return Ok((Vec::new(), Vec::new()));
        };
        let ranges: Vec<(u64, u64)> = self
            .sections()
            .into_iter()
            .filter(|(_, _, flags)| flags & section_flags::CODE != 0 && flags & section_flags::NOLOAD == 0)
            .map(|(addr, size, _)| (addr, size))
            .collect();
        let noreturn: Vec<u64> = self
            .pending_analysis
            .iter()
            .filter(|(id, _)| analysis_pass_enabled(self.arch(), id))
            .flat_map(|(_, out)| out.noreturn.iter().map(|fact| fact.addr))
            .collect();
        let flow = entry_mode_flow(self.arch(), &code_space, &ranges, vma, isa == ArmIsa::Thumb, &noreturn)?;
        let mut prior = Vec::new();
        for paint in &flow.paints {
            let end = paint.end.unwrap_or(paint.addr);
            prior.extend(context_runs(self.arch(), &code_space, paint.addr, end).unwrap_or_default());
        }
        Ok((flow.paints, prior))
    }

    /// Write bounded `paints` to the context database.
    fn paint(&self, paints: &[ContextPaint]) -> KunaResult<()> {
        let Some(code_space) = self.arch().manage().get_default_code_space().cloned() else {
            return Ok(());
        };
        for paint in paints {
            let Some(end) = paint.end else { continue };
            let begin = Address::new(Rc::clone(&code_space), paint.addr);
            let end = Address::new(Rc::clone(&code_space), end);
            self.arch().with_context_db_mut(|db| {
                db.set_variable_region(paint.var.as_bytes(), &begin, &end, paint.value)
            })?;
        }
        Ok(())
    }

    /// The seeded entries a headerless image's call sweep also starts from.
    pub(super) fn seeded_vmas(&self) -> impl Iterator<Item = u64> + '_ {
        self.seeded_functions.iter().map(|seed| seed.vma)
    }
}
