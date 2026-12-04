/*
 * Load Helios's own booth cryptography, and the tally verifier's scripts,
 * under Node.
 *
 * Test 9 (cross-implementation agreement) needs to run the SAME JavaScript a
 * voter's browser runs, not a reimplementation of it. These files are plain
 * scripts that communicate through globals, so they are evaluated into one
 * shared vm context in the order boothworker-single.js importScripts them.
 *
 * It lives here rather than in a helios/tests/ package because helios/tests.py
 * already exists as a module, and the package would shadow it.
 *
 * Nothing in heliosbooth/ is modified to accommodate Node. The handful of
 * browser globals the booth touches are stubbed here, so the measured code path
 * stays exactly the one that ships.
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const BOOTH = path.resolve(__dirname, '..', '..', 'heliosbooth');

// The load order boothworker-single.js uses. underscore first, because
// elgamal.js and paillier.js both call _() at definition time.
const SCRIPTS = [
  'js/underscore-min.js',
  'js/jscrypto/jsbn.js',
  'js/jscrypto/jsbn2.js',
  'js/jscrypto/sjcl.js',
  'js/jscrypto/class.js',
  'js/jscrypto/bigint.js',
  'js/jscrypto/random.js',
  'js/jscrypto/elgamal.js',
  'js/jscrypto/paillier.js',
  'js/jscrypto/scheme_adapters.js',
  'js/jscrypto/sha1.js',
  'js/jscrypto/sha2.js',
  'js/jscrypto/helios.js',
];

/*
 * A fresh global for the booth's scripts.
 *
 * DONT_CONTEXTIFY gives the context an ORDINARY global object. A default,
 * contextified sandbox routes every global lookup through an interceptor, and
 * jsbn resolves its helpers as globals inside its inner loops: measured here,
 * one modPow at a 2048-bit modulus with a 1024-bit exponent took ~2.1 s in a
 * sandbox and ~56 ms with an ordinary global -- the difference between a
 * 1024-bit test key being usable or not. The booth code runs unchanged either
 * way; only the host's lookup path differs. A Node without the constant
 * (before 22.8) gets a contextified empty object: correct, just slow.
 */
function createGlobal() {
  const g = vm.createContext(vm.constants && vm.constants.DONT_CONTEXTIFY);

  // Browser globals the booth reaches for. Kept minimal on purpose: every
  // stub is a place where Node and the browser could diverge, so the list
  // should stay short enough to audit.
  g.window = g;
  g.self = g;
  g.navigator = {appName: 'node', userAgent: 'node'};
  g.console = console;
  g.setInterval = () => 0;
  g.clearInterval = () => {};
  g.setTimeout = setTimeout;

  return g;
}

// Evaluate scripts, given relative to root, into the context in order.
function loadScripts(context, root, scripts) {
  for (const rel of scripts) {
    const file = path.join(root, rel);
    const code = fs.readFileSync(file, 'utf8');
    try {
      vm.runInContext(code, context, {filename: file});
    } catch (e) {
      throw new Error(`failed loading ${rel}: ${e.message}`);
    }
  }
}

function createBoothContext(extraScripts) {
  const context = createGlobal();
  loadScripts(context, BOOTH, SCRIPTS.concat(extraScripts || []));

  // Seed sjcl's generator, or Random.getRandomInteger throws
  // "generator isn't seeded".
  //
  // This mirrors what the booth itself does rather than replacing it:
  // vote.html:390 calls sjcl.random.addEntropy with randomness fetched from the
  // server, then vote.html:426 calls startCollectors for mouse/keyboard entropy.
  // Node has no DOM to collect from, so the server-randomness half is supplied
  // from crypto.randomBytes. The generator, the reduction and every consumer
  // stay exactly the ones that ship.
  const seed = require('crypto').randomBytes(128);
  const words = [];
  for (let i = 0; i < seed.length; i += 4) {
    words.push(seed.readInt32BE(i));
  }
  context.sjcl.random.addEntropy(words, 1024, 'node-crypto');

  return context;
}

/*
 * Load a compiled booth bundle instead of the individual files.
 *
 * vote.html loads one concatenated bundle, while boothworker-single.js, which
 * runs a voter's encryption, importScripts the individual files. Adding
 * paillier.js to one and not the other fails silently.
 */
function createBundleContext(bundleName) {
  const context = createGlobal();
  const file = path.join(BOOTH, 'js', bundleName);
  vm.runInContext(fs.readFileSync(file, 'utf8'), context, {filename: file});

  const seed = require('crypto').randomBytes(128);
  const words = [];
  for (let i = 0; i < seed.length; i += 4) {
    words.push(seed.readInt32BE(i));
  }
  context.sjcl.random.addEntropy(words, 1024, 'node-crypto');

  return context;
}

/*
 * Load the tally verifier's own scripts, in the order verify.html loads them
 * (minus the jQuery it uses only to fetch data and print), plus the extra
 * scripts given relative to heliosverifier/.
 */
const VERIFIER = path.resolve(__dirname, '..', '..', 'heliosverifier');

const VERIFIER_SCRIPTS = [
  'js/jscrypto/jsbn.js',
  'js/jscrypto/jsbn2.js',
  'js/jscrypto/sjcl.js',
  'js/underscore-min.js',
  'js/jscrypto/class.js',
  'js/jscrypto/bigint.js',
  'js/jscrypto/random.js',
  'js/jscrypto/elgamal.js',
  'js/jscrypto/sha1.js',
  'js/jscrypto/sha2.js',
  'js/jscrypto/helios.js',
];

function createVerifierContext(extraScripts) {
  const context = createGlobal();
  loadScripts(context, VERIFIER, VERIFIER_SCRIPTS.concat(extraScripts || []));
  return context;
}

module.exports = {createBoothContext, createBundleContext, createVerifierContext, BOOTH};
