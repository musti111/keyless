// Run from the repository with: node mobile/scripts/prepare-testflight.cjs
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { parseEnv } = require('node:util');
const { execFileSync } = require('node:child_process');

function prepare(source, parent) {
  const config = JSON.parse(fs.readFileSync(path.join(source, 'app.json'), 'utf8'));
  const beta = JSON.parse(fs.readFileSync(path.join(source, '../iphone-preview/app.json'), 'utf8')).expo;
  let endpoint = process.env.EXPO_PUBLIC_KEYLESS_SERVER_URL;
  for (const file of ['.env.production.local', '.env.local', '.env.production', '.env']) {
    const location = path.join(source, file);
    if (!endpoint && fs.existsSync(location)) endpoint = parseEnv(fs.readFileSync(location, 'utf8')).EXPO_PUBLIC_KEYLESS_SERVER_URL;
  }
  if (!endpoint) throw Error('Set EXPO_PUBLIC_KEYLESS_SERVER_URL to the main Keyless server address you use for mobile, then run again.');
  const url = new URL(endpoint);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || url.pathname !== '/') throw Error('Use the main Keyless server origin, with no path or credentials.');
  if (beta.ios.bundleIdentifier !== 'com.mustafa.keyless.beta') throw Error('Unexpected TestFlight bundle identifier.');
  fs.mkdirSync(parent, { recursive: true });
  const project = fs.mkdtempSync(path.join(parent, 'KeylessBeta-'));
  for (const file of ['App.tsx', 'index.ts', 'src', 'assets', 'package.json', 'package-lock.json', 'tsconfig.json']) {
    fs.cpSync(path.join(source, file), path.join(project, file), { recursive: true });
  }
  Object.assign(config.expo, { name: beta.name, slug: beta.slug, version: beta.version });
  Object.assign(config.expo.ios, { bundleIdentifier: beta.ios.bundleIdentifier, supportsTablet: beta.ios.supportsTablet, buildNumber: '4' });
  fs.writeFileSync(path.join(project, 'app.json'), JSON.stringify(config, null, 2) + '\n');
  fs.writeFileSync(path.join(project, '.env'), 'EXPO_PUBLIC_KEYLESS_SERVER_URL=' + url.origin + '\n');
  return project;
}

if (require.main === module) {
  if (process.platform !== 'darwin') throw Error('Run this on the Mac with Xcode.');
  const source = path.resolve(__dirname, '..');
  const project = prepare(source, path.join(os.homedir(), 'Library', 'Developer', 'KeylessBeta'));
  console.log('Preparing the redesigned app in ' + project);
  const options = { cwd: project, stdio: 'inherit' };
  execFileSync('npm', ['ci'], options);
  execFileSync('npx', ['expo', 'prebuild', '--platform', 'ios'], options);
  const workspace = fs.readdirSync(path.join(project, 'ios')).find(name => name.endsWith('.xcworkspace'));
  if (!workspace) throw Error('Xcode workspace missing. Check the CocoaPods output above.');
  execFileSync('open', [path.join(project, 'ios', workspace)], options);
}
module.exports = { prepare };
