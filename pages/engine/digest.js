// Browser stand-in for digest() from src/canonical.js. The static demo only uses it to label
// an unsaved draft policy, so it returns a fixed marker instead of a SHA-256 (which is async
// in browsers). The running gateway uses a real SHA-256 digest.
export const digest = () => 'sha256:static-demo-draft';
