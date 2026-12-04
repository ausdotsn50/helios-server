/*
 * The tally verifier's checks.
 *
 * Takes an election's published data, as verify.html downloads it, and checks
 * it without trusting the server: every cast ballot's proofs, the trustees'
 * keys, and that each published count is the decryption of the tally
 * recomputed from the ballots. Reports each check through log(line).
 *
 * Fetching the data and printing the lines are the page's job; nothing here
 * touches the network or the DOM.
 *
 * Two steps, because the ballots are public while voting is open but the
 * result and the trustees' decryptions are not until the result is released:
 *
 *   check_ballots(election_json, cast_votes, log)
 *       election_json  the election as served, a string, so that its
 *                      fingerprint is computed from the same bytes
 *       cast_votes     each voter's last cast vote; a vote of null means none
 *     returns the ballot checks' state, with .verified
 *
 *   check_tally(ballots_state, trustees_json, results, log)
 *       trustees_json  the election's trustees
 *       results        the released result, one list of counts per question
 *     returns true only if every check, ballots included, passed
 *
 *   verify_election(election_json, cast_votes, trustees_json, results, log)
 *     both steps at once
 */

var HELIOS_VERIFIER = {};

(function() {

function pretty_result(result) {
  return result ? "VERIFIED" : "FAIL";
}

// The published election data does not name its scheme: the booth's key
// parser already chose the key's type from its fields, so ask the key.
function is_paillier(election) {
  return typeof Paillier !== 'undefined' &&
         election.public_key instanceof Paillier.PublicKey;
}

// A Paillier election has exactly one trustee, holding the whole key, and no
// proof of knowledge of its secret key: what can be checked is that the
// trustee's key is the election's key, the one its decryption proofs and
// every ballot use.
function check_paillier_trustee(election, trustees, log) {
  var ok = true;

  _.each(trustees, function(trustee, i) {
    log("Trustee #" + (i+1) + ": " + trustee.email);
    if (trustee.public_key.n.equals(election.public_key.n) &&
        trustee.public_key.g.equals(election.public_key.g)) {
      log("-- PK " + trustee.public_key_hash + " -- is the election public key.");
    } else {
      log("==== ERROR, PK of trustee " + trustee.email + " is not the election public key");
      ok = false;
    }
    log("");
  });

  if (trustees.length == 1 && ok) {
    log("election public key CORRECTLY FORMED");
  } else {
    if (trustees.length != 1)
      log("==== ERROR, a Paillier election has exactly one trustee, found " + trustees.length);
    ok = false;
  }

  return ok;
}

// The Paillier trustee publishes the count itself as its decryption factor,
// with a proof that the recomputed tally ciphertext decrypts to it.
function check_paillier_count(election, trustee, tally_ciphertext, q_num, a_num, count, log) {
  var check = true;
  var m = trustee.decryption_factors[q_num][a_num];
  var proof = trustee.decryption_proofs[q_num][a_num];

  if (tally_ciphertext.verifyProof(new Paillier.Plaintext(m, election.public_key), proof,
                                   Paillier.fiatshamir_challenge_generator)) {
    log("-- Trustee " + trustee.email + ": decryption factor verifies");
  } else {
    log("==== ERROR with Trustee " + trustee.email + ": decryption factor does not verify");
    check = false;
  }

  if (!m.equals(BigInt.fromInt(count)))
    check = false;

  return check;
}

HELIOS_VERIFIER.check_ballots = function(election_json, cast_votes, log) {
  var overall_result = true;

  var election = HELIOS.Election.fromJSONString(election_json);

  // the encrypted tally, recomputed from the ballots
  var tally = [];
  for (var q_num = 0; q_num < election.questions.length; q_num++) {
    var question = election.questions[q_num];
    if (question.tally_type != "homomorphic") {
      log("PROBLEM: this election is not a straight-forward homomorphic-tally election. As a result, Helios cannot currently verify it.");
      return {verified: false, election: election, tally: null};
    }
    tally[q_num] = _.map(question.answers, function() { return 1; });
  }

  log("");
  log("<h3>Ballots</h3>");

  _.each(cast_votes, function(cast_vote, i) {
    if (cast_vote.vote == null)
      return;

    var vote = HELIOS.EncryptedVote.fromJSONObject(cast_vote.vote, election);
    log("Voter #" + (i+1));
    log("-- UUID: " + cast_vote.voter_uuid);
    log("-- Ballot Tracking Number: " + vote.get_hash());

    vote.verifyProofs(election.public_key, function(answer_num, choice_num, result, choice) {
      overall_result = overall_result && result;
      if (choice_num != null) {
        // keep track of tally
        tally[answer_num][choice_num] = choice.multiply(tally[answer_num][choice_num]);

        log("Question #" + (answer_num+1) + ", Option #" + (choice_num+1) + " -- " + pretty_result(result));
      } else {
        log("Question #" + (answer_num+1) + " OVERALL -- " + pretty_result(result));
      }
    });

    log("");
  });

  return {verified: overall_result, election: election, tally: tally};
};

HELIOS_VERIFIER.check_tally = function(ballots_state, trustees_json, results, log) {
  var election = ballots_state.election;
  var tally = ballots_state.tally;
  var overall_result = ballots_state.verified;

  if (tally == null) {
    log("<h3>FINAL RESULT</h3>");
    log("VERIFICATION FAILED");
    return false;
  }

  var trustees = _.map(trustees_json, function(trustee_json) {
    var trustee = HELIOS.Trustee.fromJSONObject(trustee_json);
    // the booth's Trustee does not carry the email; the published data does
    trustee.email = trustee_json.email;
    return trustee;
  });

  var paillier = is_paillier(election);

  log("<h3>Trustees</h3>");

  if (paillier) {
    if (!check_paillier_trustee(election, trustees, log))
      overall_result = false;
  } else {
  // ElGamal: the checks below are upstream's, kept line for line (hence not
  // re-indented inside this else)

  // the public key that we'll check
  var combined_key = 1;

  // verify the keys
  _.each(trustees, function(trustee, i) {
    log("Trustee #" + (i+1) + ": " + trustee.email);
    if (trustee.public_key.verifyKnowledgeOfSecretKey(trustee.pok, ElGamal.fiatshamir_dlog_challenge_generator)) {
      log("-- PK " + trustee.public_key_hash + " -- VERIFIED.");

      // FIXME check the public key hash
    } else {
      log("==== ERROR for PK of trustee " + trustee.email);
      overall_result = false;
    }

    combined_key = trustee.public_key.multiply(combined_key);

    log("");
  });

  // verify the combination of the keys into the final public key
  if (combined_key.equals(election.public_key)) {
    log("election public key CORRECTLY FORMED");
  } else {
    log("==== ERROR, election public key doesn't match");
    overall_result = false;
  }

  }

  log("<h3>Tally</h3>");

  _.each(tally, function(q, q_num) {
    log("Question #" + (q_num+1) + ": " + election.questions[q_num].short_name);
    _.each(q, function(a, a_num) {
      log("Answer #" + (a_num + 1) + ": " + election.questions[q_num].answers[a_num] + " - COUNT = " + results[q_num][a_num]);

      if (paillier) {
        var paillier_check = trustees.length == 1 &&
            check_paillier_count(election, trustees[0], a, q_num, a_num, results[q_num][a_num], log);
        if (!paillier_check)
          overall_result = false;
        log("-" + pretty_result(paillier_check));
        return;
      }

      var check = true;

      var decryption_factors = [];

      // go through the trustees' decryption factors and verify each one
      _.each(trustees, function(trustee) {
        if (trustee.public_key.verifyDecryptionFactor(a, trustee.decryption_factors[q_num][a_num],
                        trustee.decryption_proofs[q_num][a_num], ElGamal.fiatshamir_challenge_generator)) {
          log("-- Trustee " + trustee.email + ": decryption factor verifies");
        } else {
          log("==== ERROR with Trustee " + trustee.email + ": decryption factor does not verify");
          check = false;
          overall_result = false;
        }

        decryption_factors.push(trustee.decryption_factors[q_num][a_num]);
      });

      // recheck decryption factors
      var expected_value = election.public_key.g.modPow(BigInt.fromInt(results[q_num][a_num]), election.public_key.p);
      var recomputed_value = a.decrypt(decryption_factors).getM();
      if (!expected_value.equals(recomputed_value)) {
        check = false;
        overall_result = false;
      }

      log("-" + pretty_result(check));
    });
  });

  log("<h3>FINAL RESULT</h3>");

  if (overall_result) {
    log("ELECTION FULLY VERIFIED -- SUCCESS!");
  } else {
    log("VERIFICATION FAILED");
  }

  return overall_result;
};

HELIOS_VERIFIER.verify_election = function(election_json, cast_votes, trustees_json, results, log) {
  var ballots_state = HELIOS_VERIFIER.check_ballots(election_json, cast_votes, log);
  return HELIOS_VERIFIER.check_tally(ballots_state, trustees_json, results, log);
};

})();
