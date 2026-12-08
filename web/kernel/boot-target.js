// Match parse_root_target_from_cmdline in abi::boot.
export function parseBootCmdline(cmdline) {
  let root = '', rootflags = '', readOnly = false;
  for (const token of String(cmdline ?? '').split(/\p{White_Space}+/u)) {
    if (token.startsWith('root=')) root = token.slice(5);
    else if (token.startsWith('rootflags=')) rootflags = token.slice(10);
    else if (token === 'ro' || token === 'rw') readOnly = token === 'ro';
  }
  for (const rawFlag of rootflags.split(',')) {
    const flag = rawFlag.trim();
    if (flag === 'ro' || flag === 'rw') readOnly = flag === 'ro';
  }
  const target = { root, rootflags, readOnly, backing: null };
  const match = /^(cloudfs:|cowfs:sr:|oci:sr:)(.*)$/.exec(root);
  if (!match) return target;
  const coords = match[2] === 'default' ? ['default', 'default', 'default']
    : match[2].replace(/^sr:/, '').split(':');
  if (coords.length !== 3 || !coords.every(s => /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/.test(s))) return target;
  const [orgSlug, nsSlug, slug] = coords;
  return { ...target, backing: match[1].split(':')[0], orgSlug, nsSlug, slug };
}

export function findBootSysroot(target, sysroots) {
  return Array.isArray(sysroots) && target.backing
    ? sysroots.find(sr => sr?.backing === target.backing && sr.org_slug === target.orgSlug
      && sr.namespace_slug === target.nsSlug && sr.slug === target.slug)
    : undefined;
}

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const VOLUME_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const TENANT_RE = /^[a-z0-9-]{1,64}$/;
const ORG_ID_RE = /^org:[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const SYSROOT_ID_RE = /^sr:[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?:[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?:[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;

export function isValidCloudVolumeId(value) {
  return typeof value === 'string' && VOLUME_ID_RE.test(value) && value !== '.' && value !== '..';
}

export function isValidCloudTenant(value) {
  return typeof value === 'string' && TENANT_RE.test(value);
}

export function isValidCloudOrgId(value) {
  return typeof value === 'string' && ORG_ID_RE.test(value);
}

export function isValidCloudSysrootId(value) {
  return typeof value === 'string' && SYSROOT_ID_RE.test(value);
}

// CowFS volume identity is fixed by the selected BLS root coordinates; OCI catalog claims
// carry their verified materialized volume coordinates (canonical or source volume_id).
export function bootVolumeOptions(target, volumeId, tenant) {
  if (target.backing === 'cowfs') {
    const cloudVolumeId = `sr_${target.orgSlug}_${target.nsSlug}_${target.slug}`;
    const cloudTenant = `org-${target.orgSlug}`;
    if ((volumeId != null && volumeId !== cloudVolumeId) || (tenant != null && tenant !== cloudTenant)) {
      throw new Error('CowFS volume or tenant conflicts with the selected root.');
    }
    return { cloudVolumeId, cloudTenant };
  }
  if (target.backing === 'oci') {
    const rawVol = volumeId == null ? '' : (typeof volumeId === 'string' ? volumeId.trim() : null);
    const rawTenant = tenant == null ? '' : (typeof tenant === 'string' ? tenant.trim() : null);
    if (rawVol === null || (rawVol && !isValidCloudVolumeId(rawVol))) {
      throw new Error('Invalid OCI catalog volume ID.');
    }
    if (rawTenant === null || (rawTenant && !isValidCloudTenant(rawTenant))) {
      throw new Error('Invalid OCI catalog tenant.');
    }
    if (!rawVol) {
      if (rawTenant) {
        throw new Error('OCI catalog tenant requires a matching volume ID.');
      }
      return {};
    }
    return rawTenant
      ? { cloudVolumeId: rawVol, cloudTenant: rawTenant }
      : { cloudVolumeId: rawVol };
  }
  return {};
}

function imageRepository(imageRef) {
  if (typeof imageRef !== 'string') return null;
  const trimmed = imageRef.trim();
  if (!trimmed || trimmed.startsWith('ddi:')) return null;
  const ref = trimmed.replace(/^oci:/, '').trim();
  const match = /^([^:@]+)(?:@sha256:[0-9a-f]{64}|:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})$/.exec(ref);
  const repo = match?.[1];
  return repo && repo.length <= 255 && repo.split('/').every(s => /^[a-z0-9]+(?:(?:\.|_{1,2}|-+)[a-z0-9]+)*$/.test(s))
    ? repo : null;
}

function resolveRegistryOnlyClaimPin({ orgSlug, nsSlug, slug }, claim) {
  const derivedOrgId = typeof orgSlug === 'string' && SLUG_RE.test(orgSlug) ? `org:${orgSlug}` : null;
  const derivedSysrootId = derivedOrgId
    && typeof nsSlug === 'string' && SLUG_RE.test(nsSlug)
    && typeof slug === 'string' && SLUG_RE.test(slug)
    ? `sr:${orgSlug}:${nsSlug}:${slug}`
    : null;
  const rawOrgId = claim?.org_id ?? claim?.orgId ?? null;
  const rawSysrootId = claim?.sysroot_id ?? claim?.sysrootId ?? claim?.id ?? null;
  let explicitOrgId = null;
  if (rawOrgId !== null && rawOrgId !== undefined) {
    if (typeof rawOrgId !== 'string' || !isValidCloudOrgId(rawOrgId.trim())) {
      throw new Error('The selected OCI sysroot has an invalid org_id.');
    }
    explicitOrgId = rawOrgId.trim();
    if (derivedOrgId && explicitOrgId !== derivedOrgId) {
      throw new Error('The selected OCI sysroot org_id conflicts with the boot target.');
    }
  }
  let explicitSysrootId = null;
  if (rawSysrootId !== null && rawSysrootId !== undefined) {
    if (typeof rawSysrootId !== 'string' || !isValidCloudSysrootId(rawSysrootId.trim())) {
      throw new Error('The selected OCI sysroot has an invalid sysroot_id.');
    }
    explicitSysrootId = rawSysrootId.trim();
    if (derivedSysrootId && explicitSysrootId !== derivedSysrootId) {
      throw new Error('The selected OCI sysroot ID conflicts with the boot target.');
    }
  }
  const orgId = explicitOrgId ?? derivedOrgId;
  const sysrootId = explicitSysrootId ?? derivedSysrootId;
  if (!isValidCloudOrgId(orgId) || !isValidCloudSysrootId(sysrootId) || orgId !== `org:${sysrootId.split(':')[1]}`) {
    throw new Error('The selected registry-only OCI sysroot has no valid org_id or sysroot_id.');
  }
  return { org_id: orgId, sysroot_id: sysrootId };
}

export function bootCloudScope(target, volumeId, imageRef, claim = null) {
  const { backing, readOnly } = target ?? {};
  if (backing === 'cowfs') {
    const trimmedVol = typeof volumeId === 'string' ? volumeId.trim() : '';
    if (!isValidCloudVolumeId(trimmedVol)) {
      throw new Error('The selected CowFS sysroot has no resolved volume ID.');
    }
    const ro = Boolean(readOnly);
    return {
      cloud_fs: false,
      volumes: true,
      volume_ids: [trimmedVol],
      volumes_ro: ro,
      devices: [],
      containers: false,
      relay: false,
      registry_pull: false,
      sysroot_ro: ro,
    };
  }
  if (backing === 'oci') {
    // Phase 3 R2 B1 + R4 B1: OCI catalog claims mount their verified os-cowfs volume (requiring
    // `volumes: true` + explicit `volume_ids`), while digest-pinned registry-only OCI claims
    // require `org_id`, `sysroot_id`, `registry_pull: true`, and explicit `registry_repos` so
    // token exchange targets the verified workspace shard (`org-<slug>`) and exact claim.
    const rawVol = volumeId == null ? '' : (typeof volumeId === 'string' ? volumeId.trim() : null);
    if (rawVol === null || (rawVol && !isValidCloudVolumeId(rawVol))) {
      throw new Error('The selected OCI sysroot has an invalid volume ID.');
    }
    const volumes = rawVol.length > 0;
    const repo = imageRepository(imageRef);
    const registryPull = repo !== null;
    if (!volumes && !registryPull) {
      throw new Error('The selected OCI sysroot has no valid volume ID or image repository.');
    }
    const registryOnlyPin = !volumes && registryPull
      ? resolveRegistryOnlyClaimPin(target ?? {}, claim)
      : null;
    return {
      cloud_fs: false,
      volumes,
      volume_ids: volumes ? [rawVol] : [],
      volumes_ro: true,
      devices: [],
      containers: false,
      relay: false,
      registry_pull: registryPull,
      ...(registryPull ? { registry_repos: [repo] } : {}),
      ...(registryOnlyPin ?? {}),
      sysroot_ro: true,
    };
  }
  const ro = Boolean(readOnly);
  return {
    cloud_fs: backing === 'cloudfs',
    volumes: false,
    volume_ids: [],
    volumes_ro: true,
    devices: [],
    containers: false,
    relay: false,
    registry_pull: false,
    sysroot_ro: ro,
  };
}

// Phase 3 R2 H11 + R3 H13: Union a selected `cloud:` ESP volume ID into the Stage 0 Cloud boot
// scope so reopening a Cloud ESP on a distinct volume from the Cloud root succeeds WITHOUT
// granting write authority to the Cloud ESP volume (`ro_volume_ids` keeps the ESP strictly RO).
export function mergeCloudEspBootScope(baseScope, cloudEspVolumeId) {
  const espVol = typeof cloudEspVolumeId === 'string' ? cloudEspVolumeId.trim() : '';
  if (!espVol) return baseScope;
  if (!isValidCloudVolumeId(espVol)) {
    throw new Error('Invalid Cloud ESP volume ID.');
  }
  if (!baseScope) {
    return {
      cloud_fs: false,
      volumes: true,
      volume_ids: [espVol],
      volumes_ro: true,
      devices: [],
      containers: false,
      relay: false,
      registry_pull: false,
      sysroot_ro: true,
    };
  }
  const existing = Array.isArray(baseScope.volume_ids) ? baseScope.volume_ids : [];
  const mergedIds = existing.includes(espVol) ? [...existing] : [...existing, espVol];
  const volumesRo = baseScope.volumes ? Boolean(baseScope.volumes_ro) : true;
  const existingRo = Array.isArray(baseScope.ro_volume_ids) ? baseScope.ro_volume_ids : [];
  const nextScope = {
    ...baseScope,
    ...(Array.isArray(baseScope.devices) ? { devices: [...baseScope.devices] } : {}),
    ...(Array.isArray(baseScope.registry_repos) ? { registry_repos: [...baseScope.registry_repos] } : {}),
    ...(typeof baseScope.org_id === 'string' ? { org_id: baseScope.org_id } : {}),
    ...(typeof baseScope.sysroot_id === 'string' ? { sysroot_id: baseScope.sysroot_id } : {}),
    volumes: true,
    volume_ids: mergedIds,
    // Keep global read-only unless the selected root volume itself legitimately requested RW.
    // When `volumes_ro` is false, pin `espVol` inside `ro_volume_ids` so the minted credential
    // never grants write authority to the Cloud ESP volume (R2-H13).
    // For digest-only OCI roots (`cloud_fs: false`), `org_id`, `sysroot_id`, `registry_pull`,
    // and `registry_repos` stay intact so Worker admits the `volume_id = null` OCI claim (R4-H12).
    volumes_ro: volumesRo,
  };
  if (!volumesRo) {
    const roSet = [];
    for (const id of existingRo) {
      if (mergedIds.includes(id) && !roSet.includes(id)) roSet.push(id);
    }
    if (!roSet.includes(espVol)) roSet.push(espVol);
    nextScope.ro_volume_ids = roSet;
  } else {
    delete nextScope.ro_volume_ids;
  }
  return nextScope;
}

export function validStage0Scope(scope, { allowIssuedMeta = false } = {}) {
  if (!scope || typeof scope !== 'object' || Array.isArray(scope)) return false;
  const proto = Object.getPrototypeOf(scope);
  if (proto !== Object.prototype && proto !== null) return false;
  for (const [key, value] of Object.entries(scope)) {
    switch (key) {
      case 'cloud_fs': case 'volumes': case 'volumes_ro': case 'registry_pull': case 'sysroot_ro':
        if (typeof value !== 'boolean') return false;
        break;
      case 'volume_ids': case 'registry_repos':
        if (!Array.isArray(value) || !Array.from(value).every(s => typeof s === 'string' && s.trim().length > 0)) return false;
        break;
      case 'ro_volume_ids':
        if (!Array.isArray(value) || !Array.from(value).every(s => typeof s === 'string' && s === s.trim() && isValidCloudVolumeId(s))) return false;
        break;
      case 'devices': case 'cluster_prefixes':
        if (!Array.isArray(value) || value.length) return false;
        break;
      case 'containers': case 'relay': case 'registry_push':
      case 'cluster_read': case 'cluster_write': case 'cluster_watch': case 'cluster_lease': case 'cluster_compact':
        if (value !== false) return false;
        break;
      case 'policy_epoch':
        if (!allowIssuedMeta || (value !== null && (!Number.isInteger(value) || value < 0))) return false;
        break;
      case 'org_id':
        if (value === null) {
          if (!allowIssuedMeta) return false;
        } else if (!isValidCloudOrgId(value)) {
          return false;
        }
        break;
      case 'sysroot_id':
        if (value === null) {
          if (!allowIssuedMeta) return false;
        } else if (!isValidCloudSysrootId(value)) {
          return false;
        }
        break;
      case 'cluster_node_id': case 'net': case 'overlay': case 'namespace_id':
        if (!allowIssuedMeta || value !== null) return false;
        break;
      default: return false;
    }
  }
  const hasOrgId = typeof scope.org_id === 'string';
  const hasSysrootId = typeof scope.sysroot_id === 'string';
  if (hasSysrootId && (!hasOrgId || scope.org_id !== `org:${scope.sysroot_id.split(':')[1]}`)) {
    return false;
  }
  const volumeIds = Array.isArray(scope.volume_ids) ? scope.volume_ids : [];
  const volumeIdSet = new Set(volumeIds);
  const roVols = Array.isArray(scope.ro_volume_ids) ? scope.ro_volume_ids : [];
  const roUnique = new Set(roVols).size === roVols.length;
  // Phase 3 R4-H11: Permit standalone `ro_volume_ids` write-denial lists when
  // `volumes === false && volume_ids.length === 0`, while keeping strict subset enforcement
  // whenever `volume_ids` is non-empty.
  const roVolsValid = roVols.length === 0
    || (roUnique && (
      (!scope.volumes && volumeIds.length === 0)
      || (Boolean(scope.volumes) && volumeIds.length > 0 && roVols.every(id => volumeIdSet.has(id)))
    ));
  return (!scope.volumes || volumeIds.length > 0)
    && roVolsValid
    && (!scope.registry_pull || scope.registry_repos?.length > 0);
}

const CANONICAL_STAGE0_SCOPE_DEFAULTS = Object.freeze({
  cloud_fs: false,
  volumes: false,
  volume_ids: [],
  ro_volume_ids: [],
  volumes_ro: false,
  devices: [],
  containers: false,
  relay: false,
  registry_pull: false,
  registry_repos: [],
  registry_push: false,
  org_id: null,
  sysroot_id: null,
  sysroot_ro: false,
  cluster_read: false,
  cluster_write: false,
  cluster_watch: false,
  cluster_lease: false,
  cluster_compact: false,
  cluster_prefixes: [],
});

// Phase 3 R2 H11: Compare ALL canonical Stage 0 capability fields so inspecting a Cloud ESP
// (or switching to a narrower scope) NEVER retains an over-broad prior grant (e.g. `cloud_fs: true`).
export function matchesBootScope(current, wanted) {
  if (!validStage0Scope(current, { allowIssuedMeta: true })) return false;
  if (!validStage0Scope(wanted)) return false;
  const canonicalWanted = { ...CANONICAL_STAGE0_SCOPE_DEFAULTS, ...wanted };
  return Object.entries(canonicalWanted).every(([key, value]) => {
    if (Array.isArray(value)) {
      const actual = Array.isArray(current[key]) ? current[key] : [];
      if (actual.length !== value.length) return false;
      const sortedActual = [...actual].sort();
      const sortedWanted = [...value].sort();
      return sortedWanted.every((id, i) => id === sortedActual[i]);
    }
    if (value === null || typeof value === 'string') {
      return (current[key] ?? null) === value;
    }
    return (current[key] ?? false) === value;
  });
}

// Phase 3 R4-H24: On unattended boot, discard stored Cloud metadata/pins ONLY when a
// higher-precedence URL `cmdline` query parameter (`cmdlineFromUrl === true`) selects a
// different `root=` than the stored target (preferring `storedCmdlineOverride` when saved
// alongside `cloudImageRef`, else the selected entry cmdline). A `stored.cmdlineOverride`
// saved together with `stored.cloudImageRef` MUST NOT discard its own pin.
export function isBootOverrideRootReplaced(
  effectiveOverride,
  entryCmdline,
  { interactive = false, defaultEntryCmdline = '' } = {},
) {
  if (interactive || effectiveOverride?.cmdlineFromUrl !== true) return false;
  if (typeof effectiveOverride.cmdlineOverride !== 'string') return false;
  const hasStoredCmdline = typeof effectiveOverride.storedCmdlineOverride === 'string';
  const hasExplicitEntry = Boolean(effectiveOverride.bootEntryOverride || effectiveOverride.bootEntry);
  const hasStoredCloudMeta = Boolean(
    effectiveOverride.cloudImageRef
    || effectiveOverride.cloudCatalogId
    || effectiveOverride.cloudVolumeId
    || effectiveOverride.cloudTenant,
  );
  if (!hasStoredCmdline && !hasExplicitEntry && !hasStoredCloudMeta) return false;
  const baseCmdline = hasStoredCmdline
    ? effectiveOverride.storedCmdlineOverride
    : (hasExplicitEntry ? entryCmdline : defaultEntryCmdline);
  const cmdline = effectiveOverride.cmdlineOverride;
  if (cmdline === baseCmdline) return false;
  return parseBootCmdline(cmdline).root !== parseBootCmdline(baseCmdline).root;
}
