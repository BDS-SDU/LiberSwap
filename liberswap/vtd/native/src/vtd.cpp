#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <gmp.h>
#include "nizk.h"
#include "util.h"
#include "Shamir.h"
#include "lhp.h"
#include "vtd.h"
#include <vector>


void Setup_VTD(VTD_crs_t& crs , uint64_t lambda, uint64_t T)  {
	mpz_t crs_range;
	mpz_init(crs_range);
	ZKSetup(lambda, crs_range);
	LHP_PSetup(crs.params, lambda, T);
	mpz_set(crs.crs_range, crs_range);
	mpz_clear(crs_range);
}


void Commit_VTD(LHP_Puzzle* Z, Proof* proofs, mpz_t H, mpz_t* w_shares, mpz_t* H_shares, mpz_t w, VTD_crs_t& crs, mpz_t g, mpz_t prime, int n, int t , uint64_t lambda) {
	generate_shares(n, t, w, prime, w_shares);
	for (int i = 1; i <= n; i++) {
		mpz_powm(H_shares[i], g, w_shares[i], crs.crs_range);
	}
	LHP_Puzzle puzzle;
	for (int i = 1; i <= n; i++) {
		LHP_PGen(puzzle, crs.params, w_shares[i]);
		Z[i] = puzzle;
	}
	mpz_t hash;
	mpz_init(hash);
	Proof proof;
	for (int i = 1; i <= n; i++) {
		hash_mpz(Z[i].u, Z[i].v, hash);
		ZKprove(proof, crs.crs_range, hash , w_shares[i] ,lambda);
		proofs[i] = proof;
	}
	mpz_clear(hash);
	
}


bool Verify_VTD(VTD_crs_t& crs, LHP_Puzzle* Z, mpz_t H, mpz_t* H_shares, mpz_t* w_shares, Proof* proofs, mpz_t g, mpz_t prime, int n, int t) {
	if (n <= 0 || t <= 0 || t > n || mpz_cmp_ui(crs.crs_range, 0) <= 0 || mpz_probab_prime_p(prime, 25) == 0) {
		return false;
	}

	mpz_t hash, expected_share, proven_share, recovered_secret, expected_commitment;
	mpz_inits(hash, expected_share, proven_share, recovered_secret, expected_commitment, NULL);
	bool valid = true;
	for (int i = 1; i <= n && valid; i++) {
		hash_mpz(Z[i].u, Z[i].v, hash);
		if (ZKverify(crs.crs_range, hash, proofs[i]) != 0) {
			valid = false;
			break;
		}
		if (mpz_divisible_p(proofs[i].P, crs.crs_range) == 0) {
			valid = false;
			break;
		}
		mpz_divexact(proven_share, proofs[i].P, crs.crs_range);
		if (mpz_cmp(proven_share, w_shares[i]) != 0) {
			valid = false;
			break;
		}
		mpz_powm(expected_share, g, w_shares[i], crs.crs_range);
		if (mpz_cmp(H_shares[i], expected_share) != 0) {
			valid = false;
		}
	}

	if (valid) {
		std::vector<int> x(t + 1);
		for (int i = 1; i <= t; i++) {
			x[i] = i;
		}
		recover_secret(t, x.data(), w_shares, prime, recovered_secret);
		mpz_powm(expected_commitment, g, recovered_secret, crs.crs_range);
		valid = mpz_cmp(H, expected_commitment) == 0;
	}
	mpz_clears(hash, expected_share, proven_share, recovered_secret, expected_commitment, NULL);
	return valid;
}
