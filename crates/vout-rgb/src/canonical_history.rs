use super::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn failure() -> RgbAdapterError { RgbAdapterError::CanonicalPromotionRequiresRecovery }

fn descendant_states(
    directories: &[PathBuf], target: Option<[u8; 32]>,
) -> Result<Vec<(PathBuf, [u8; 32])>, RgbAdapterError> {
    let next = AtomicUsize::new(0);
    let found = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let handles = (0..directories.len().min(8)).map(|_| scope.spawn(|| {
            let mut states = Vec::new();
            while !found.load(Ordering::Relaxed) {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(directory) = directories.get(index) else { break; };
                let Ok(child) = sdk_state_commitment(directory) else { continue; };
                states.push((directory.clone(), child));
                if Some(child) == target { found.store(true, Ordering::Relaxed); }
            }
            states
        })).collect::<Vec<_>>();
        handles.into_iter().map(|handle| handle.join().map_err(|_| failure()))
            .collect::<Result<Vec<_>, _>>()
            .map(|groups| groups.into_iter().flatten().collect())
    })
}

pub(super) fn clone_parent(directory: &Path, network: WalletNetwork) -> Result<[u8; 32], RgbAdapterError> {
    let metadata = fs::symlink_metadata(directory).map_err(|_| failure())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || !owner_only_directory(&metadata) { return Err(failure()); }
    let name = directory.file_name().and_then(|name| name.to_str()).ok_or_else(failure)?;
    let operation = parse_hex_commitment(name)?;
    let path = directory.join(CLONED_EVIDENCE_FILE);
    let metadata = fs::symlink_metadata(&path).map_err(|_| failure())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || !owner_only_file(&metadata)
        || metadata.len() == 0 || metadata.len() > ACTIVE_GENERATION_MARKER_MAX_BYTES {
        return Err(failure());
    }
    let mut text = String::new();
    File::open(&path).map_err(|_| failure())?.take(ACTIVE_GENERATION_MARKER_MAX_BYTES + 1)
        .read_to_string(&mut text).map_err(|_| failure())?;
    let parent = text.lines().find_map(|line| line.strip_prefix("snapshot_commitment="))
        .ok_or_else(failure).and_then(parse_hex_commitment)?;
    let expected = evidence_text(&[
        ("version", "1".to_owned()), ("phase", "state_cloned".to_owned()),
        ("network", network.as_str().to_owned()), ("operation_commitment", hex_commitment(&operation)),
        ("snapshot_commitment", hex_commitment(&parent)),
    ]);
    if text != expected { return Err(failure()); }
    Ok(parent)
}

fn descendant_path(
    root: &Path, network: WalletNetwork, ancestor: [u8; 32], active: &ActiveSdkState,
    excluded: &BTreeSet<PathBuf>,
) -> Result<Vec<(PathBuf, [u8; 32], [u8; 32])>, RgbAdapterError> {
    let started = std::time::Instant::now();
    if ancestor == active.state_commitment { return Ok(Vec::new()); }
    let active_parent = clone_parent(&active.data_dir, network)?;
    if active_parent == ancestor {
        return Ok(vec![(active.data_dir.clone(), ancestor, active.state_commitment)]);
    }
    let staging = root.join(SEND_STAGING_SUBDIR);
    let metadata = fs::symlink_metadata(&staging).map_err(|_| failure())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || !owner_only_directory(&metadata) { return Err(failure()); }
    let mut children: BTreeMap<[u8; 32], Vec<PathBuf>> = BTreeMap::new();
    for entry in fs::read_dir(&staging).map_err(|_| failure())? {
        let path = entry.map_err(|_| failure())?.path();
        if excluded.contains(&path) { continue; }
        if let Ok(parent) = clone_parent(&path, network) { children.entry(parent).or_default().push(path); }
    }
    eprintln!("VOUT_RGB_HISTORY stage=indexed elapsed_ms={}", started.elapsed().as_millis());
    let mut queue = VecDeque::from([ancestor]);
    let mut reached = BTreeSet::from([ancestor]);
    let mut via: BTreeMap<[u8; 32], ([u8; 32], PathBuf)> = BTreeMap::new();
    'search: loop {
        let parent = queue.pop_front().ok_or_else(failure)?;
        let directories = children.remove(&parent).unwrap_or_default();
        for (directory, child) in descendant_states(&directories, Some(active_parent))? {
            if reached.insert(child) {
                via.insert(child, (parent, directory));
                if child == active_parent { break 'search; }
                queue.push_back(child);
            }
        }
    }
    eprintln!("VOUT_RGB_HISTORY stage=searched elapsed_ms={}", started.elapsed().as_millis());
    let mut path = vec![(active.data_dir.clone(), active_parent, active.state_commitment)];
    let mut cursor = active_parent;
    while cursor != ancestor {
        let (previous, directory) = via.get(&cursor).ok_or_else(failure)?;
        path.push((directory.clone(), *previous, cursor));
        cursor = *previous;
    }
    Ok(path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbGenerationCompaction {
    pub removed: usize,
    pub removal_failed: usize,
}

pub fn compact_generation_history(
    root: &Path, network: WalletNetwork,
) -> Result<RgbGenerationCompaction, RgbAdapterError> {
    if !network.is_bitcoin_public() { return Err(RgbAdapterError::InvalidRequest); }
    validate_public_network_binding(root, network)?;
    if !pending_active_generation_paths(root)?.is_empty() { return Err(failure()); }
    let staging = root.join(SEND_STAGING_SUBDIR);
    let metadata = fs::symlink_metadata(&staging).map_err(|_| failure())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || !owner_only_directory(&metadata) { return Err(failure()); }
    let active = resolve_active_sdk_state(root, network, false)?;

    let mut parents = BTreeMap::new();
    for entry in fs::read_dir(&staging).map_err(|_| failure())? {
        let path = entry.map_err(|_| failure())?.path();
        if let Ok(parent) = clone_parent(&path, network) { parents.insert(path, parent); }
    }
    let paths = parents.keys().cloned().collect::<Vec<_>>();
    let states = descendant_states(&paths, None)?.into_iter().collect::<BTreeMap<_, _>>();
    let operations = states.iter().filter(|(path, _)| !generation_holds_no_operation(path))
        .map(|(_, state)| *state).collect::<BTreeSet<_>>();
    let edges = states.iter().map(|(path, state)| (parents[path], *state)).collect::<Vec<_>>();
    let from_operations = closure(operations.iter().copied(), &edges, |(parent, child)| (parent, child));
    let to_active = closure([active.state_commitment], &edges, |(parent, child)| (child, parent));
    let doomed = states.iter()
        .filter(|(path, state)| **path != active.data_dir && generation_holds_no_operation(path)
            && !(parents[*path] != **state
                && from_operations.contains(&parents[*path]) && to_active.contains(*state)))
        .map(|(path, _)| path.clone()).collect::<BTreeSet<_>>();

    for state in operations.intersection(&to_active).filter(|state| **state != active.state_commitment) {
        descendant_path(root, network, *state, &active, &doomed)?;
    }
    let mut compaction = RgbGenerationCompaction { removed: 0, removal_failed: 0 };
    for path in &doomed {
        if fs::remove_dir_all(path).is_ok() { compaction.removed += 1; } else { compaction.removal_failed += 1; }
    }
    let _ = sync_directory(&staging);
    let after = resolve_active_sdk_state(root, network, false)?;
    if after.data_dir != active.data_dir || after.state_commitment != active.state_commitment { return Err(failure()); }
    Ok(compaction)
}

fn closure(
    start: impl IntoIterator<Item = [u8; 32]>, edges: &[([u8; 32], [u8; 32])],
    direction: impl Fn(([u8; 32], [u8; 32])) -> ([u8; 32], [u8; 32]),
) -> BTreeSet<[u8; 32]> {
    let mut next: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
    for (from, to) in edges.iter().map(|edge| direction(*edge)) { next.entry(from).or_default().push(to); }
    let mut reached = start.into_iter().collect::<BTreeSet<_>>();
    let mut queue = reached.iter().copied().collect::<VecDeque<_>>();
    while let Some(state) = queue.pop_front() {
        for to in next.get(&state).into_iter().flatten() {
            if reached.insert(*to) { queue.push_back(*to); }
        }
    }
    reached
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descendant_search_reads_all_candidates_or_finds_an_exact_target() {
        let fixture = tempfile::tempdir().expect("private candidate trees");
        let mut directories = Vec::new();
        for index in 0..24 {
            let directory = fixture.path().join(index.to_string());
            fs::create_dir_all(directory.join(WALLET_SUBDIR)).unwrap();
            fs::create_dir_all(directory.join(CONTRACTS_SUBDIR)).unwrap();
            fs::write(directory.join(WALLET_SUBDIR).join("state"), [index as u8]).unwrap();
            directories.push(directory);
        }
        directories.insert(3, fixture.path().join("incomplete-clone"));
        let expected = directories.iter().filter_map(|path|
            sdk_state_commitment(path).ok().map(|hash| (path.clone(), hash)))
            .collect::<BTreeMap<_, _>>();
        let mut unreachable = [0; 32];
        while expected.values().any(|hash| hash == &unreachable) { unreachable[0] += 1; }
        let all = descendant_states(&directories, Some(unreachable)).expect("invalid sibling is not a path");
        assert_eq!(all.into_iter().collect::<BTreeMap<_, _>>(), expected);
        let target = *expected.values().last().unwrap();
        let found = descendant_states(&directories, Some(target)).expect("exact target is found");
        assert!(found.iter().any(|(_, hash)| *hash == target));
        assert!(found.iter().all(|(path, hash)| expected.get(path) == Some(hash)));
    }
}
