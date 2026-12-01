const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const LIBS = {
  win32: ['koon_node.dll', `koon.win32-${process.arch}-msvc.node`],
  linux: ['libkoon_node.so', `koon.linux-${process.arch}-gnu.node`],
  darwin: ['libkoon_node.dylib', `koon.darwin-${process.arch}.node`],
};
const entry = LIBS[process.platform];
if (!entry) throw new Error(`unsupported platform: ${process.platform}`);

execFileSync('cargo', ['build', '--release', '-p', 'koon-node'], { stdio: 'inherit' });
const metadata = execFileSync('cargo', ['metadata', '--format-version', '1', '--no-deps'], {
  encoding: 'utf8',
  maxBuffer: 64 * 1024 * 1024,
});
const target = JSON.parse(metadata).target_directory;
fs.copyFileSync(path.join(target, 'release', entry[0]), path.join(__dirname, entry[1]));
