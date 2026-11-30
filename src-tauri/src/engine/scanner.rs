use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Catalog {
    schema_version: u32,
    revision: u32,
    rules: Vec<CatalogRule>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CatalogRule {
    id: String,
    scope: String,
    path: PathBuf,
    app_id: String,
    app: String,
    name: String,
    category: String,
    executable: bool,
    processes: Vec<String>,
    bundle_ids: Vec<String>,
    includes: Vec<String>,
    exclusions: Vec<String>,
    reason: String,
    impact: String,
}
fn load_catalog() -> Result<Catalog> {
    let catalog: Catalog =
        serde_json::from_str(include_str!("../../rules/catalog.json")).map_err(error)?;
    if catalog.schema_version != 1 || catalog.revision == 0 {
        return Err("内置规则版本无效".into());
    }
    let mut ids = HashSet::new();
    for rule in &catalog.rules {
        if !ids.insert(&rule.id)
            || rule.path.as_os_str().is_empty()
            || rule
                .path
                .components()
                .any(|p| !matches!(p, Component::Normal(_)))
            || (rule.executable && rule.includes.is_empty())
        {
            return Err("内置规则范围无效".into());
        }
        for pattern in rule.includes.iter().chain(&rule.exclusions) {
            if pattern.is_empty()
                || Path::new(pattern)
                    .components()
                    .any(|p| !matches!(p, Component::Normal(_)))
                || pattern.contains('\\')
            {
                return Err("内置规则筛选无效".into());
            }
        }
    }
    Ok(catalog)
}
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn scope_options() -> Vec<ScopeOption> {
    [
        (
            "cache",
            "应用缓存",
            "仅扫描内置已知应用的缓存路径，不推断其他 Cache 目录",
            true,
            true,
            "日常检查",
        ),
        (
            "browser",
            "浏览器资源",
            "Safari 与 Chrome 的已知缓存路径，不读取书签、密码或正文",
            true,
            true,
            "日常检查",
        ),
        (
            "logs",
            "日志与诊断",
            "仅启动盘用户目录中超过 30 天的诊断文件",
            true,
            true,
            "日常检查",
        ),
        (
            "old",
            "旧版本与更新副本",
            "尚未实现版本引用核验；请通过所属工具管理",
            true,
            false,
            "残留与开发环境",
        ),
        (
            "residual",
            "卸载残留",
            "尚未实现可靠的安装记录与残留归属核验",
            true,
            false,
            "残留与开发环境",
        ),
        (
            "dev",
            "开发构建与依赖",
            "仅 Xcode DerivedData 内的构建产物和索引，排除源码及 SourcePackages",
            true,
            true,
            "残留与开发环境",
        ),
        (
            "downloads",
            "下载与安装包",
            "仅识别 Downloads 顶层 .dmg/.pkg，默认建议保留",
            false,
            true,
            "按需检查",
        ),
        (
            "data",
            "本地用户资料",
            "仅识别已知微信资料位置，始终待处理，不提供文件操作",
            false,
            true,
            "按需检查",
        ),
        (
            "preferences",
            "应用偏好与设置",
            "仅识别已知偏好文件，始终待处理",
            false,
            true,
            "按需检查",
        ),
        (
            "models",
            "模型与功能资源",
            "仅识别 Ollama 模型目录，始终待处理",
            false,
            true,
            "按需检查",
        ),
    ]
    .into_iter()
    .map(
        |(id, name, description, recommended, supported, group)| ScopeOption {
            id: id.into(),
            name: name.into(),
            description: description.into(),
            group: group.into(),
            recommended,
            supported,
        },
    )
    .collect()
}

fn catalog_signature() -> String {
    format!(
        "catalog-v2:{:x}",
        Sha256::digest(include_bytes!("../../rules/catalog.json"))
    )
}
struct Rule {
    path: PathBuf,
    app_id: String,
    app: String,
    name: String,
    category: String,
    selector: String,
    recursive: bool,
    processes: Vec<String>,
    executable: bool,
    recommendation: String,
    reason: String,
    impact: String,
    rule_id: String,
    rule_version: u32,
    includes: Vec<String>,
    exclusions: Vec<String>,
    bundle_ids: Vec<String>,
}
fn rule(
    home: &Path,
    path: &str,
    app_id: &str,
    app: &str,
    name: &str,
    category: &str,
    executable: bool,
    processes: &[&str],
) -> Rule {
    Rule {
        path: home.join(path),
        app_id: app_id.into(),
        app: app.into(),
        name: name.into(),
        category: category.into(),
        selector: catalog_signature(),
        recursive: true,
        processes: processes.iter().map(|s| s.to_string()).collect(),
        executable,
        recommendation: if executable { "clean" } else { "retain" }.into(),
        reason: if executable {
            "内置规则限定的可重建缓存；所属应用关闭且文件状态稳定后可隔离"
        } else {
            "用户资料、设置或受管理资源，仅识别占用，不执行文件操作"
        }
        .into(),
        rule_id: "builtin-dynamic".into(),
        rule_version: 2,
        includes: if executable {
            vec!["*".into()]
        } else {
            Vec::new()
        },
        exclusions: Vec::new(),
        bundle_ids: Vec::new(),
        impact: if executable {
            "下次使用可能需要重新生成或下载缓存；文件占用不是保证可释放空间"
        } else {
            "处理可能影响资料、偏好或应用功能，请通过所属应用管理并核对备份"
        }
        .into(),
    }
}
fn rules(engine: &Engine, scope: &str) -> Result<Vec<Rule>> {
    let h = &engine.home;
    let catalog = load_catalog()?;
    let mut out: Vec<Rule> = catalog
        .rules
        .into_iter()
        .filter(|r| r.scope == scope)
        .map(|r| Rule {
            path: h.join(r.path),
            app_id: r.app_id,
            app: r.app,
            name: r.name,
            category: r.category,
            selector: catalog_signature(),
            recursive: true,
            processes: r.processes,
            executable: r.executable,
            recommendation: if r.executable { "clean" } else { "retain" }.into(),
            reason: r.reason,
            impact: r.impact,
            rule_id: r.id,
            rule_version: catalog.revision,
            includes: r.includes,
            exclusions: r.exclusions,
            bundle_ids: r.bundle_ids,
        })
        .collect();
    let mut dynamic = match scope {
        "dev" => {
            let base = h.join("Library/Developer/Xcode/DerivedData");
            let mut r = Vec::new();
            if path_present(&base)? {
                validate_root(engine, &base)?;
                let paths = filesystem::read_dir_beneath(h, &base)?;
                if paths.len() > 5000 {
                    return Err("DerivedData 目录超过枚举上限，未宣称完成".into());
                }
                for path in paths {
                    let meta = fs::symlink_metadata(&path).map_err(error)?;
                    if !meta.is_dir() || meta.file_type().is_symlink() {
                        continue;
                    }
                    for (suffix, label) in [
                        ("Build/Intermediates.noindex", "构建中间产物"),
                        ("Build/Products", "项目构建产物"),
                        ("Index.noindex", "项目索引"),
                    ] {
                        let p = path.join(suffix);
                        let rel = p
                            .strip_prefix(h)
                            .map_err(error)?
                            .to_str()
                            .ok_or("路径无法无损表示")?;
                        let project = path.file_name().unwrap_or_default().to_string_lossy();
                        r.push(rule(
                            h,
                            rel,
                            "xcode",
                            "Xcode",
                            &format!("{project} · {label}"),
                            "cache",
                            true,
                            &["Xcode", "xcodebuild", "swift-frontend", "clang"],
                        ));
                    }
                }
            }
            r
        }
        "logs" | "downloads" => {
            let base = h.join(if scope == "logs" {
                "Library/Logs/DiagnosticReports"
            } else {
                "Downloads"
            });
            let mut r = Vec::new();
            if path_present(&base)? {
                validate_root(engine, &base)?;
                let paths = filesystem::read_dir_beneath(h, &base)?;
                if paths.len() > 10000 {
                    return Err("目录超过候选识别上限，未宣称完成".into());
                }
                for path in paths {
                    let m = fs::symlink_metadata(&path).map_err(error)?;
                    if !m.is_file() || m.file_type().is_symlink() {
                        continue;
                    }
                    let ext = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs()
                        .saturating_sub(m.mtime().max(0) as u64);
                    let eligible = if scope == "logs" {
                        ["ips", "crash", "diag", "hang", "spin"].contains(&ext.as_str())
                            && secs > 30 * 86400
                    } else {
                        ["dmg", "pkg"].contains(&ext.as_str())
                    };
                    if !eligible {
                        continue;
                    }
                    let rel = path
                        .strip_prefix(h)
                        .map_err(error)?
                        .to_str()
                        .ok_or("路径无法无损表示")?;
                    let label = path.file_name().unwrap_or_default().to_string_lossy();
                    let mut entry = rule(
                        h,
                        rel,
                        if scope == "logs" {
                            "diagnostics"
                        } else {
                            "downloads"
                        },
                        if scope == "logs" {
                            "系统诊断"
                        } else {
                            "下载目录"
                        },
                        &label,
                        if scope == "logs" { "logs" } else { "installer" },
                        secs > 600,
                        &[],
                    );
                    entry.recursive = false;
                    if scope == "downloads" {
                        entry.recommendation = "retain".into();
                        entry.reason =
                            "安装包可能用于离线重装或版本回退，默认保留；需主动选择并确认".into();
                        entry.impact =
                            "移除后需要重新获取安装包，离线重装和旧版本回退可能受影响".into();
                    } else {
                        entry.reason = "已超过 30 天保留期的顶层诊断文件，不包含近期记录".into();
                        entry.impact = "该历史诊断无法继续用于排障，请先保留需要的记录".into();
                    }
                    r.push(entry);
                }
            }
            r
        }
        _ => Vec::new(),
    };
    for entry in &mut dynamic {
        entry.rule_id = format!("builtin-{}-{}", scope, entry.category);
        if entry.app_id == "xcode" {
            entry.bundle_ids = vec!["com.apple.dt.Xcode".into()];
        }
    }
    out.extend(dynamic);
    out.retain(|r| r.path != engine.data_dir && !r.path.starts_with(&engine.data_dir));
    Ok(out)
}
fn path_present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(error(e)),
    }
}
fn validate_root(engine: &Engine, path: &Path) -> Result<()> {
    let relative = path
        .strip_prefix(&engine.home)
        .map_err(|_| "扫描路径越出用户目录")?;
    let mut current = engine.home.clone();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err("路径包含特殊或越界组件".into());
        };
        current.push(name);
        let m = fs::symlink_metadata(&current).map_err(error)?;
        if m.file_type().is_symlink() {
            return Err("路径包含符号链接，未跟随".into());
        }
    }
    Ok(())
}
struct StatMetadata(libc::stat);
impl StatMetadata {
    fn dev(&self) -> u64 {
        self.0.st_dev as u64
    }
    fn ino(&self) -> u64 {
        self.0.st_ino as u64
    }
    fn len(&self) -> u64 {
        self.0.st_size.max(0) as u64
    }
    fn mtime(&self) -> i64 {
        self.0.st_mtime
    }
    fn mtime_nsec(&self) -> i64 {
        self.0.st_mtime_nsec
    }
    fn mode(&self) -> u32 {
        self.0.st_mode as u32
    }
    fn is_file(&self) -> bool {
        self.mode() & libc::S_IFMT as u32 == libc::S_IFREG as u32
    }
    fn is_dir(&self) -> bool {
        self.mode() & libc::S_IFMT as u32 == libc::S_IFDIR as u32
    }
    fn is_symlink(&self) -> bool {
        self.mode() & libc::S_IFMT as u32 == libc::S_IFLNK as u32
    }
}
#[derive(Serialize)]
struct TreeNode {
    path: String,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    nanos: i64,
    mode: u32,
}
pub(super) fn collect(
    engine: &Engine,
    root: &Path,
    recursive: bool,
    cancel: &AtomicBool,
) -> Result<(Vec<Member>, String, Vec<String>)> {
    let (members, digest, issues, _) = collect_filtered(engine, root, recursive, cancel, None)?;
    Ok((members, digest, issues))
}
struct Filter<'a> {
    app_id: &'a str,
    includes: &'a [String],
    exclusions: &'a [String],
}
fn component_match(pattern: &str, value: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let value = value.to_lowercase();
    match pattern.split_once('*') {
        Some((prefix, suffix)) => {
            !suffix.contains('*')
                && value.starts_with(prefix)
                && value.ends_with(suffix)
                && value.len() >= prefix.len() + suffix.len()
        }
        None => pattern == value,
    }
}
fn components(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}
fn below_pattern(relative: &Path, pattern: &str) -> bool {
    let path = components(relative);
    let pattern = components(Path::new(pattern));
    path.len() >= pattern.len()
        && pattern
            .iter()
            .zip(&path)
            .all(|(p, v)| component_match(p, v))
}
fn excluded_by_pattern(relative: &Path, pattern: &str) -> bool {
    if !pattern.contains('/') {
        components(relative)
            .iter()
            .any(|part| component_match(pattern, part))
    } else {
        below_pattern(relative, pattern)
    }
}
fn may_reach_pattern(relative: &Path, pattern: &str) -> bool {
    let path = components(relative);
    let pattern = components(Path::new(pattern));
    path.iter()
        .zip(&pattern)
        .all(|(v, p)| component_match(p, v))
}
fn collect_filtered(
    engine: &Engine,
    root: &Path,
    recursive: bool,
    cancel: &AtomicBool,
    filter: Option<Filter<'_>>,
) -> Result<(Vec<Member>, String, Vec<String>, Vec<String>)> {
    let protections = if filter.is_some() {
        engine.list_protections()?
    } else {
        Vec::new()
    };
    let (mut excluded, mut unknown, mut protected) = (0u64, 0u64, 0u64);
    validate_root(engine, root)?;
    let root_meta = filesystem::metadata_beneath(&engine.home, root)?;
    let dev = root_meta.st_dev as u64;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut members = Vec::new();
    let mut nodes = Vec::new();
    let mut issues = Vec::new();
    while let Some((path, depth)) = stack.pop() {
        if cancel.load(Ordering::SeqCst) {
            return Err("扫描已取消，此项目清单未提交".into());
        }
        if nodes.len() >= 100000 || depth > 64 {
            issues.push("达到扫描数量或深度上限，覆盖不完整".into());
            break;
        }
        if let Some(filter) = &filter {
            if Engine::protection_reason(&protections, filter.app_id, &path).is_some() {
                protected += 1;
                continue;
            }
            let relative = path.strip_prefix(root).map_err(error)?;
            if filter
                .exclusions
                .iter()
                .any(|pattern| excluded_by_pattern(relative, pattern))
            {
                excluded += 1;
                continue;
            }
            if !relative.as_os_str().is_empty()
                && !filter.includes.is_empty()
                && !filter
                    .includes
                    .iter()
                    .any(|pattern| may_reach_pattern(relative, pattern))
            {
                unknown += 1;
                continue;
            }
        }
        let stat = match filesystem::metadata_beneath(&engine.home, &path) {
            Ok(m) => m,
            Err(e) => {
                issues.push(format!("{}：{e}", path.display()));
                continue;
            }
        };
        let meta = StatMetadata(stat);
        let Some(text) = path.strip_prefix(root).unwrap_or(&path).to_str() else {
            issues.push("发现不可无损表示的文件名，已跳过".into());
            continue;
        };
        nodes.push(TreeNode {
            path: text.into(),
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime: meta.mtime(),
            nanos: meta.mtime_nsec(),
            mode: meta.mode(),
        });
        if meta.is_symlink() {
            issues.push("含符号链接，未跟随；整项仅供识别".into());
            continue;
        }
        if meta.dev() != dev {
            issues.push("含不同文件系统，未继续枚举".into());
            continue;
        }
        #[cfg(target_os = "macos")]
        if meta.0.st_flags & 0x40000000 != 0 {
            issues.push("含云占位内容，未触发下载".into());
            continue;
        }
        if path.starts_with(&engine.data_dir) {
            issues.push("应用自身资料已排除".into());
            continue;
        }
        if meta.is_file() {
            if let Some(filter) = &filter {
                let relative = path.strip_prefix(root).map_err(error)?;
                if !relative.as_os_str().is_empty()
                    && !filter.includes.is_empty()
                    && !filter
                        .includes
                        .iter()
                        .any(|pattern| below_pattern(relative, pattern))
                {
                    unknown += 1;
                    continue;
                }
            }
            if meta.0.st_nlink > 1 {
                issues
                    .push("发现硬链接及可能的清单外别名，当前不支持安全处理；整项仅供识别".into());
            }
            members.push(Member {
                path: path.clone(),
                dev: meta.dev(),
                ino: meta.ino(),
                size: meta.len(),
                allocated: (meta.0.st_blocks as u64).saturating_mul(512),
                mtime: meta.mtime(),
                mtime_ns: meta.mtime_nsec(),
                ctime: meta.0.st_ctime,
                ctime_ns: meta.0.st_ctime_nsec,
                mode: meta.mode(),
                nlink: meta.0.st_nlink as u64,
            });
        } else if meta.is_dir() {
            if recursive {
                match filesystem::read_dir_beneath(&engine.home, &path) {
                    Ok(paths) => {
                        for child in paths.into_iter().rev() {
                            stack.push((child, depth + 1));
                        }
                    }
                    Err(e) => issues.push(e),
                }
            }
        } else {
            issues.push("含特殊文件类型，未处理".into());
        }
    }
    members.sort_by(|a, b| a.path.cmp(&b.path));
    nodes.sort_by(|a, b| a.path.cmp(&b.path));
    issues.sort();
    issues.dedup();
    let digest = format!("{:x}", Sha256::digest(json(&nodes)?.as_bytes()));
    let mut notes = Vec::new();
    if excluded > 0 {
        notes.push(format!("按应用例外保留 {excluded} 个节点"));
    }
    if unknown > 0 {
        notes.push(format!("保留 {unknown} 个未匹配已知用途的节点"));
    }
    if protected > 0 {
        notes.push(format!("永久保护已排除 {protected} 个节点"));
    }
    Ok((members, digest, issues, notes))
}
#[cfg(target_os = "macos")]
fn active_processes(names: &[String]) -> Result<Vec<String>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    unsafe extern "C" {
        fn proc_listpids(
            kind: u32,
            typeinfo: u32,
            buffer: *mut libc::c_void,
            buffersize: i32,
        ) -> i32;
        fn proc_name(pid: i32, buffer: *mut libc::c_void, buffersize: u32) -> i32;
    }
    let needed = unsafe { proc_listpids(1, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Err("无法验证所属应用进程，保持待处理".into());
    }
    let mut pids = vec![0i32; needed as usize / 4 + 256];
    let bytes = unsafe { proc_listpids(1, 0, pids.as_mut_ptr().cast(), (pids.len() * 4) as i32) };
    if bytes <= 0 || bytes as usize >= pids.len() * 4 {
        return Err("进程快照不完整，保持待处理".into());
    }
    let mut active = BTreeSet::new();
    for pid in pids.into_iter().take(bytes as usize / 4).filter(|p| *p > 0) {
        let mut buffer = [0u8; 1024];
        let n = unsafe { proc_name(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
        if n > 0 {
            let name = String::from_utf8_lossy(&buffer[..n as usize]);
            for expected in names {
                if name.as_ref() == expected || name.starts_with(&format!("{expected} ")) {
                    active.insert(name.to_string());
                }
            }
        }
    }
    Ok(active.into_iter().collect())
}
#[cfg(not(target_os = "macos"))]
fn active_processes(names: &[String]) -> Result<Vec<String>> {
    if cfg!(test) {
        Ok(Vec::new())
    } else if names.is_empty() {
        Ok(Vec::new())
    } else {
        Err("此平台未实现应用占用核验，仅识别候选".into())
    }
}

pub(super) fn revalidate(engine: &Engine, manifest: &Manifest) -> Result<()> {
    if !manifest.executable || !manifest.issues.is_empty() {
        return Err("此清单不满足执行条件，仅保持待处理".into());
    }
    if manifest.policy_revision != engine.policy_revision()? {
        return Err("保留规则已变化，请重新扫描和审阅".into());
    }
    let (members, digest, issues) = if cfg!(test) && manifest.rule_id == "legacy-fixture" {
        collect(
            engine,
            &manifest.root,
            manifest.recursive,
            &AtomicBool::new(false),
        )?
    } else {
        if manifest.rule_version != load_catalog()?.revision
            || manifest.selector != catalog_signature()
        {
            return Err("内置规则已更新，请重新扫描和审阅".into());
        }
        let (members, digest, issues, _) = collect_filtered(
            engine,
            &manifest.root,
            manifest.recursive,
            &AtomicBool::new(false),
            Some(Filter {
                app_id: &manifest.app_id,
                includes: &manifest.includes,
                exclusions: &manifest.exclusions,
            }),
        )?;
        (members, digest, issues)
    };
    if digest != manifest.tree_digest || members != manifest.members || !issues.is_empty() {
        return Err("扫描后目录成员、文件身份或修改状态变化，请重新扫描与审阅".into());
    }
    if manifest_volume_differs(engine, &members) {
        return Err("隔离区卷身份不可核实或候选跨卷，保持待处理".into());
    }
    let active = active_processes(&manifest.processes)?;
    if !active.is_empty() {
        return Err(format!("所属应用或任务仍在运行：{}", active.join("、")));
    }
    Ok(())
}
fn manifest_volume_differs(engine: &Engine, members: &[Member]) -> bool {
    filesystem::directory_identity(&engine.data_dir, &engine.vault_dir)
        .map(|directory| members.iter().any(|member| member.dev != directory.dev))
        .unwrap_or(true)
}
pub(super) fn scan(
    engine: &Engine,
    scope_ids: Vec<String>,
    cancel: &AtomicBool,
) -> Result<ScanResult> {
    let _guard = engine.write_lock.lock().map_err(error)?;
    let options = scope_options();
    let scope_ids: BTreeSet<_> = scope_ids.into_iter().collect();
    if scope_ids.is_empty()
        || scope_ids
            .iter()
            .any(|s| !options.iter().any(|o| &o.id == s))
    {
        return Err("请选择内置的有效检查范围".into());
    }
    let scan_id = id();
    let started_at = now();
    let mut ownership = if !cfg!(test)
        && scope_ids
            .iter()
            .any(|scope| !["logs", "downloads", "old", "residual"].contains(&scope.as_str()))
    {
        crate::ownership::collect(&engine.home, cancel).ok()
    } else {
        None
    };
    let policy_revision = engine.policy_revision()?;
    let mut items = Vec::new();
    let mut coverage = Vec::new();
    for scope in scope_ids {
        if cancel.load(Ordering::SeqCst) {
            coverage.push(Coverage {
                scope_id: scope,
                status: "cancelled".into(),
                message: "范围尚未检查，扫描已取消".into(),
                item_count: 0,
                file_count: 0,
            });
            continue;
        }
        let option = options.iter().find(|o| o.id == scope).unwrap();
        if !option.supported {
            coverage.push(Coverage {
                scope_id: scope,
                status: "unsupported".into(),
                message: option.description.clone(),
                item_count: 0,
                file_count: 0,
            });
            continue;
        }
        let candidates = match rules(engine, &scope) {
            Ok(r) => r,
            Err(e) => {
                coverage.push(Coverage {
                    scope_id: scope,
                    status: "unavailable".into(),
                    message: e,
                    item_count: 0,
                    file_count: 0,
                });
                continue;
            }
        };
        let mut scope_count = 0usize;
        let mut file_count = 0u64;
        let mut issues = Vec::new();
        let mut retained_notes = Vec::new();
        if !["logs", "downloads"].contains(&scope.as_str())
            && ownership
                .as_ref()
                .is_some_and(|inventory| !inventory.warnings().is_empty())
        {
            issues.push("应用安装元数据检查不完整，不能据此认定软件已卸载或资源独占归属".into());
        }
        for rule in candidates {
            match fs::symlink_metadata(&rule.path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    issues.push(error(e));
                    continue;
                }
                Ok(_) => {}
            }
            let (members, digest, mut limitations, notes) = match collect_filtered(
                engine,
                &rule.path,
                rule.recursive,
                cancel,
                Some(Filter {
                    app_id: &rule.app_id,
                    includes: &rule.includes,
                    exclusions: &rule.exclusions,
                }),
            ) {
                Ok(c) => c,
                Err(e) => {
                    issues.push(e);
                    continue;
                }
            };
            retained_notes.extend(notes.clone());
            if members.is_empty() {
                issues.extend(limitations);
                continue;
            }
            let mut ready = rule.executable && limitations.is_empty();
            if manifest_volume_differs(engine, &members) {
                ready = false;
                limitations.push(
                    "候选文件与应用隔离区不在同一文件系统，保留为待处理，不会复制后删除".into(),
                );
            }
            if !rule.executable {
                limitations.push("此类别当前仅提供只读识别，请通过所属应用处理".into());
            }
            match active_processes(&rule.processes) {
                Ok(active) if !active.is_empty() => {
                    ready = false;
                    limitations.push(format!("请先退出所属应用与任务：{}", active.join("、")));
                }
                Err(e) => {
                    ready = false;
                    limitations.push(e);
                }
                _ => {}
            }
            if !limitations.is_empty() {
                issues.extend(limitations.clone());
            }
            let manifest_id = id();
            let manifest = Manifest {
                id: manifest_id.clone(),
                root: rule.path.clone(),
                members,
                tree_digest: digest,
                selector: rule.selector,
                recursive: rule.recursive,
                processes: rule.processes,
                issues: if rule.executable {
                    limitations.clone()
                } else {
                    Vec::new()
                },
                executable: rule.executable,
                policy_revision,
                rule_id: rule.rule_id.clone(),
                rule_version: rule.rule_version,
                includes: rule.includes.clone(),
                exclusions: rule.exclusions.clone(),
                app_id: rule.app_id.clone(),
            };
            let size = manifest.members.iter().map(|m| m.size).sum::<u64>();
            let mut entities = HashSet::new();
            let allocated = manifest
                .members
                .iter()
                .filter(|m| entities.insert((m.dev, m.ino)))
                .map(|m| m.allocated)
                .sum::<u64>();
            let mut evidence = vec![
                Evidence {
                    id: id(),
                    label: format!(
                        "内置规则 {} · 版本 {}；仅元数据枚举，未知内容保留",
                        rule.rule_id, rule.rule_version
                    ),
                    checked_at: now(),
                    source: "bundled-rules/catalog-v2".into(),
                },
                Evidence {
                    id: id(),
                    label: "保存逐成员卷、文件身份、大小与修改时间；执行前重新核验".into(),
                    checked_at: now(),
                    source: "local-manifest".into(),
                },
            ];
            if !rule.exclusions.is_empty() {
                evidence.push(Evidence {
                    id: id(),
                    label: format!("应用保留项：{}", rule.exclusions.join("、")),
                    checked_at: now(),
                    source: "bundled-rules/exceptions".into(),
                });
            }
            for note in notes {
                evidence.push(Evidence {
                    id: id(),
                    label: note,
                    checked_at: now(),
                    source: "local-retention-policy".into(),
                });
            }
            if !rule.bundle_ids.is_empty() {
                let owners = rule
                    .bundle_ids
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>();
                if let Some(inventory) = &mut ownership {
                    let owner = inventory.inspect(&owners);
                    evidence.push(Evidence { id: id(), label: format!("应用归属线索：{}；{}；Bundle ID {}；版本 {}；签名团队 {}。共享容器关联不代表独占归属。", owner.status, owner.message, owner.bundle_id.as_deref().unwrap_or("未确认"), owner.version.as_deref().unwrap_or("未确认"), owner.team_id.as_deref().unwrap_or("未确认")), checked_at: now(), source: "local-application-inventory".into() });
                } else {
                    evidence.push(Evidence {
                        id: id(),
                        label: "未取得应用安装元数据；路径规则不代表完整的安装和共享引用核验"
                            .into(),
                        checked_at: now(),
                        source: "local-application-inventory".into(),
                    });
                }
            }
            let item = ScanItem {
                id: id(),
                snapshot_id: scan_id.clone(),
                app_id: rule.app_id,
                app_name: rule.app,
                name: rule.name,
                category: rule.category,
                scope: scope.clone(),
                size_bytes: size.to_string(),
                allocated_bytes: allocated.to_string(),
                file_count: manifest.members.len() as u64,
                recommendation: if ready {
                    rule.recommendation
                } else {
                    "review".into()
                },
                ready,
                reason: rule.reason,
                impact: rule.impact,
                path_display: rule.path.display().to_string(),
                conditions: limitations,
                evidence,
                manifest_id: manifest_id.clone(),
            };
            file_count += item.file_count;
            scope_count += 1;
            engine.save("manifests", &manifest_id, &manifest)?;
            items.push(item);
        }
        issues.sort();
        issues.dedup();
        let cancelled = cancel.load(Ordering::SeqCst);
        retained_notes.sort();
        retained_notes.dedup();
        let mut message: String = if issues.is_empty() {
            "已检查此范围的内置支持路径；没有匹配路径不表示全软件或全磁盘已扫描".into()
        } else {
            format!("仅覆盖内置路径；{}", issues.join("；"))
        };
        if !retained_notes.is_empty() {
            message.push_str(&format!("；{}", retained_notes.join("；")));
        }
        coverage.push(Coverage {
            scope_id: scope,
            status: if cancelled {
                "cancelled"
            } else if issues.is_empty() {
                "complete"
            } else {
                "partial"
            }
            .into(),
            message,
            item_count: scope_count,
            file_count,
        });
    }
    let result = ScanResult {
        id: scan_id.clone(),
        started_at,
        finished_at: now(),
        cancelled: cancel.load(Ordering::SeqCst),
        coverage,
        items,
    };
    engine.save("scans", &scan_id, &result)?;
    Ok(result)
}

#[cfg(test)]
mod rule_tests {
    use super::*;
    fn fixture() -> (tempfile::TempDir, Engine) {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        fs::create_dir(&home).unwrap();
        let engine = Engine::new(directory.path().join("private"), home).unwrap();
        (directory, engine)
    }
    #[test]
    fn catalog_is_valid_and_executable_roots_have_explicit_leaf_allowlists() {
        let catalog = load_catalog().unwrap();
        assert_eq!(catalog.revision, 2);
        assert!(catalog.rules.len() >= 9);
        for entry in catalog.rules {
            if entry.executable {
                assert!(!entry.includes.is_empty());
                assert!(!entry.includes.contains(&"*".into()));
            }
        }
        assert!(below_pattern(
            Path::new("Profile 2/Cache/Cache_Data/file"),
            "Profile */Cache"
        ));
        assert!(!below_pattern(
            Path::new("Profile 2/Cache2/user"),
            "Profile */Cache"
        ));
    }
    #[test]
    fn cache_rules_keep_unknown_account_and_offline_content() {
        let (_directory, engine) = fixture();
        let root = engine.home.join("Library/Caches/com.spotify.client");
        for (relative, content) in [
            ("Cache/file", "cache"),
            ("Cache/Storage/offline", "nested offline music"),
            ("Storage/offline", "offline music"),
            ("Local Storage/account", "account"),
            ("unknown.bin", "unknown"),
        ] {
            let path = root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        let scan = engine
            .scan(vec!["cache".into()], &AtomicBool::new(false))
            .unwrap();
        let item = scan.items.iter().find(|i| i.app_id == "spotify").unwrap();
        assert_eq!(item.size_bytes, "5");
        assert_eq!(item.file_count, 1);
        let manifest: Manifest = engine.load("manifests", &item.manifest_id).unwrap();
        assert_eq!(manifest.members[0].path, root.join("Cache/file"));
        assert!(manifest.exclusions.contains(&"Storage".into()));
        assert!(root.join("Storage/offline").exists());
        assert!(scan.coverage[0].message.contains("保留"));
    }
    #[test]
    fn filtered_revalidation_never_includes_new_unknown_paths() {
        let (_directory, engine) = fixture();
        let root = engine.home.join("Library/Caches/com.microsoft.VSCode");
        fs::create_dir_all(root.join("Cache")).unwrap();
        fs::write(root.join("Cache/one"), b"safe").unwrap();
        let scan = engine
            .scan(vec!["cache".into()], &AtomicBool::new(false))
            .unwrap();
        let item = scan.items.iter().find(|i| i.app_id == "vscode").unwrap();
        let mut manifest: Manifest = engine.load("manifests", &item.manifest_id).unwrap();
        manifest.processes.clear();
        manifest.issues.clear();
        assert!(revalidate(&engine, &manifest).is_ok());
        fs::create_dir_all(root.join("UnknownDocuments")).unwrap();
        fs::write(root.join("UnknownDocuments/personal"), b"keep").unwrap();
        assert!(revalidate(&engine, &manifest).is_err());
        assert!(root.join("UnknownDocuments/personal").exists());
    }
    #[test]
    fn explicit_single_file_installers_remain_visible_under_leaf_rules() {
        let (_directory, engine) = fixture();
        let path = engine.home.join("Downloads/setup.dmg");
        fs::create_dir(path.parent().unwrap()).unwrap();
        fs::write(&path, b"installer").unwrap();
        let file = File::open(&path).unwrap();
        file.set_times(
            std::fs::FileTimes::new()
                .set_modified(SystemTime::now() - std::time::Duration::from_secs(3600)),
        )
        .unwrap();
        let scan = engine
            .scan(vec!["downloads".into()], &AtomicBool::new(false))
            .unwrap();
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].recommendation, "retain");
    }
}
