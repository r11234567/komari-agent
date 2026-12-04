const { createHash, createPublicKey, verify } = require('node:crypto');
const { existsSync, lstatSync, readFileSync, readdirSync, writeFileSync } = require('node:fs');
const { join, resolve } = require('node:path');

const linuxArchitectures = ['386', 'amd64', 'arm', 'arm64', 'loong64'];
const windowsArchitectures = ['386', 'amd64', 'arm64'];
const darwinArchitectures = ['amd64', 'arm64'];
const freeBSDArchitectures = ['386', 'amd64', 'arm', 'arm64'];
const linuxComponents = ['komari-agent', 'komari-host', 'komari-agent-rescue'];
const digest = data => createHash('sha256').update(data).digest('hex');
const classicPin = 'release-signing-key.json';
const pqPin = 'release-signing-key-pq.json';

// The Linux installer requires both components and their individual checksums
// from one tag, even for an update or a metrics-only installation.
function prepareSnapshotAssets(directory, version) {
  if (!/^Snapshot-\d{10}$/.test(version || '')) throw new Error('An exact Snapshot version is required');
  const names = readdirSync(directory);
  const required = linuxArchitectures.flatMap(arch =>
    linuxComponents.map(component => `${component}-linux-${arch}`));
  for (const name of required) {
    for (const file of [name, `${name}.sha256`]) {
      if (!names.includes(file)) throw new Error(`Missing Linux installer asset: ${file}`);
      const stat = lstatSync(join(directory, file));
      if (!stat.isFile() || stat.size === 0) throw new Error(`Invalid Linux installer asset: ${file}`);
    }
    const checksum = readFileSync(join(directory, `${name}.sha256`), 'utf8').trim();
    const match = /^([a-fA-F0-9]{64})\s+\*?(\S+)$/.exec(checksum);
    if (!match || match[2] !== name || match[1].toLowerCase() !== digest(readFileSync(join(directory, name)))) {
      throw new Error(`Checksum mismatch or invalid sidecar: ${name}.sha256`);
    }
  }
  verifySignedAssets(directory, names, version, false);
  const assets = names.filter(name => name === classicPin || name === pqPin || name.startsWith('komari-agent-') ||
    /^komari-host-linux-(386|amd64|arm|arm64|loong64)(\.sha256|\.release(\.pq)?\.json)?$/.test(name)).sort();
  const checksums = assets.map(name => {
    if (!/^[a-zA-Z0-9_.-]+$/.test(name) || !lstatSync(join(directory, name)).isFile()) {
      throw new Error(`Invalid snapshot asset: ${name}`);
    }
    return `${digest(readFileSync(join(directory, name)))}  ${name}\n`;
  }).join('');
  writeFileSync(join(directory, 'SHA256SUMS'), checksums);
  return [...assets, 'SHA256SUMS'].map(name => join(directory, name));
}

function verifySignedAssets(directory, names, version, allComponents) {
  const readPublisher = name => {
    const file = join(directory, name);
    if (!existsSync(file) || !lstatSync(file).isFile() || lstatSync(file).size > 8192) throw new Error(`Invalid publisher key file: ${name}`);
    return JSON.parse(readFileSync(file, 'utf8'));
  };
  const profiles = {
    'Ed25519': { keySize: 32, signatureSize: 64, prefix: '302a300506032b6570032100', type: 'ed25519', suffix: '.release.json' },
    'ML-DSA-65': { keySize: 1952, signatureSize: 3309, prefix: '308207b2300b0609608648016503040312038207a100', type: 'ml-dsa-65', suffix: '.release.pq.json' },
  };
  const signing = [['Ed25519', readPublisher(classicPin)]];
  if (names.includes(pqPin)) {
    signing.push(['ML-DSA-65', readPublisher(pqPin)]);
  } else if (names.some(name => name.endsWith('.release.pq.json'))) {
    throw new Error('Missing post-quantum publisher key');
  }
  const verification = signing.map(([algorithm, publisher]) => {
    if (publisher.algorithm !== algorithm || !publisher.key_id) throw new Error('Invalid publisher algorithm or key ID');
    const profile = profiles[algorithm];
    const rawKey = Buffer.from(publisher.public_key, 'base64');
    if (rawKey.length !== profile.keySize) throw new Error('Invalid publisher public key');
    const key = createPublicKey({ key: Buffer.concat([Buffer.from(profile.prefix, 'hex'), rawKey]), format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== profile.type) throw new Error('Invalid publisher key type');
    return { profile, key, keyID: publisher.key_id };
  });
  const platforms = { linux: linuxArchitectures, windows: windowsArchitectures, darwin: darwinArchitectures, freebsd: freeBSDArchitectures };
  const signedTargets = Object.entries(platforms).flatMap(([os, architectures]) => {
    const components = allComponents || os === 'linux' ? linuxComponents : ['komari-agent'];
    return architectures.flatMap(arch => components.map(component => ({ component, os, arch })));
  });
  for (const { component, os, arch } of signedTargets) {
    const name = `${component}-${os}-${arch}${os === 'windows' ? '.exe' : ''}`;
    if (!names.includes(name) || !lstatSync(join(directory, name)).isFile()) throw new Error(`Missing signed installer asset: ${name}`);
    const sha256 = digest(readFileSync(join(directory, name)));
    for (const { profile, key, keyID } of verification) {
      const file = join(directory, name + profile.suffix);
      if (!existsSync(file) || !lstatSync(file).isFile()) throw new Error(`Missing signed release metadata: ${name}`);
      const signed = JSON.parse(readFileSync(file, 'utf8'));
      const payload = Buffer.from(signed.payload, 'base64');
      const signature = Buffer.from(signed.signature, 'base64');
      if (signed.key_id !== keyID || signature.length !== profile.signatureSize || !verify(null, payload, key, signature)) throw new Error(`Untrusted release signature: ${name}`);
      const metadata = JSON.parse(payload.toString('utf8'));
      if (metadata.schema !== 'komari.release.v1' || metadata.component !== component || metadata.version !== version || metadata.os !== os || metadata.arch !== arch || metadata.sha256 !== sha256) throw new Error(`Release binding mismatch: ${name}`);
    }
  }
}

module.exports = { prepareSnapshotAssets, linuxArchitectures, windowsArchitectures, darwinArchitectures, freeBSDArchitectures };
if (require.main === module) {
  try {
    const directory = resolve(process.argv[2] || 'artifacts');
    const version = process.argv[3];
    if (process.argv[4] === '--all-components') {
      if (!version) throw new Error('An exact release version is required');
      verifySignedAssets(directory, readdirSync(directory), version, true);
    } else {
      for (const asset of prepareSnapshotAssets(directory, version)) console.log(asset);
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
