/*
 * Run the tally verifier's checks on an election's published data.
 *
 *     node helios/js_bridge/verify_election.js <input.json> > <output.json>
 *
 * The input holds exactly what verify.html fetches from Helios: the election
 * JSON (as served, so its fingerprint is computed from the same bytes), each
 * voter's last cast ballot, the trustees and the result (null until it is
 * released). The output is the verdict on the ballots, the overall verdict
 * (null without a result) and the lines the page would have printed.
 */

const fs = require('fs');
const {createVerifierContext} = require('./booth_context');

function main() {
  const input = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const ctx = createVerifierContext(['js/verify_election.js']);

  const log = [];
  const record = function(line) { log.push(line); };
  const verifier = ctx.HELIOS_VERIFIER;

  // Until the result is released only the ballots are published, and the
  // page checks just those: so does this.
  const ballots = verifier.check_ballots(input.election, input.ballots, record);
  let verified = null;
  if (input.result != null) {
    verified = verifier.check_tally(ballots, input.trustees, input.result, record);
  }

  process.stdout.write(JSON.stringify(
    {ballots_verified: ballots.verified, verified: verified, log: log}));
}

main();
