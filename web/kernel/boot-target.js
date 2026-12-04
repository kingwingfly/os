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

// CowFS volume identity is fixed by the selected BLS root coordinates.
export function bootVolumeOptions(target, volumeId, tenant) {
  if (target.backing !== 'cowfs') return {};
  const cloudVolumeId = `sr_${target.orgSlug}_${target.nsSlug}_${target.slug}`;
  const cloudTenant = `org-${target.orgSlug}`;
  if ((volumeId != null && volumeId !== cloudVolumeId) || (tenant != null && tenant !== cloudTenant)) {
    throw new Error('CowFS volume or tenant conflicts with the selected root.');
  }
  return { cloudVolumeId, cloudTenant };
}

function imageRepository(imageRef) {
  if (typeof imageRef !== 'string') return null;
  const ref = imageRef.replace(/^oci:/, '').trim();
  const match = /^([^:@]+)(?:@sha256:[0-9a-f]{64}|:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})$/.exec(ref);
  const repo = match?.[1];
  return repo && repo.length <= 255 && repo.split('/').every(s => /^[a-z0-9]+(?:(?:\.|_{1,2}|-+)[a-z0-9]+)*$/.test(s))
    ? repo : null;
}

export function bootCloudScope({ backing, readOnly }, volumeId, imageRef) {
  const volumes = backing === 'cowfs';
  if (volumes && (typeof volumeId !== 'string' || !volumeId.trim())) {
    throw new Error('The selected CowFS sysroot has no resolved volume ID.');
  }
  const registryPull = backing === 'oci';
  const repo = registryPull ? imageRepository(imageRef) : null;
  if (registryPull && !repo) {
    throw new Error('The selected OCI sysroot has no valid image repository.');
  }
  return {
    cloud_fs: backing === 'cloudfs',
    volumes,
    volume_ids: volumes ? [volumeId] : [],
    volumes_ro: volumes ? readOnly : true,
    devices: [],
    containers: false,
    relay: false,
    registry_pull: registryPull,
    ...(registryPull ? { registry_repos: [repo] } : {}),
    sysroot_ro: registryPull || readOnly,
  };
}
