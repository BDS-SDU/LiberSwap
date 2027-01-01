#include <stdio.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <gmp.h>
#include "lhp.h"
#include "util.h"
#include "vtd.h"
#include "nizk.h"
#include "Shamir.h"
#include <util.h>
#include <chrono>
#include <iostream>

const int n = 256;
const int t = 128;
const uint64_t lambda = 100;
const uint64_t T = 16;

int main() {
	//~~~~~~~~~~~~~~~~~~~~~~~~~~~~~Setup~~~~~~~~~~~~~~~~~~~~~~~~~~
	/*
	Setup: CRS, secret, and generator
	*/
	auto start = std::chrono::high_resolution_clock::now();

	VTD_crs_t crs;
	Setup_VTD(crs, lambda, T);
	gmp_printf("crs_range = %Zd\n", crs.crs_range);

	mpz_t w;
	mpz_init(w);
	mpz_t prime;
	mpz_init(prime);
	generate_prime(prime, lambda);
	gmp_printf("prime = %Zd\n", prime);

	// Generate the Shamir secret inside the field used for interpolation.
	gmp_randstate_t state;
	gmp_randinit_default(state);
	gmp_randseed_ui(state, rand());
	mpz_urandomm(w, state, prime);
	gmp_randclear(state);
	gmp_printf("w = %Zd\n", w);

	mpz_t g;
	mpz_init(g);
	random_group_element(g, crs.crs_range);
	gmp_printf("g = %Zd\n", g);

	mpz_t H;
	mpz_init(H);
	mpz_powm(H, g, w, crs.crs_range);
	gmp_printf("H = %Zd\n", H);

	auto end = std::chrono::high_resolution_clock::now();
	std::chrono::duration<double> diff = end - start;
	std::cout << "Setup time: " << diff.count() << " seconds" << std::endl;
	//~~~~~~~~~~~~~~~~~~~~~~~~~~~~~Commit~~~~~~~~~~~~~~~~~~~~~~~~~~
	 start = std::chrono::high_resolution_clock::now();

	LHP_Puzzle Z[n + 1];
	Proof proofs [n + 1];
	mpz_t w_shares[n + 1];
	mpz_t H_shares [n + 1];
	
	for (int i = 0; i <= n; i++) {
		mpz_init(w_shares[i]);
		mpz_init(H_shares[i]);
	}

	Commit_VTD(Z, proofs, H, w_shares, H_shares, w, crs, g, prime, n, t, lambda);

	end = std::chrono::high_resolution_clock::now();
	diff = end - start;
	std::cout << "Commit time: " << diff.count() << " seconds" << std::endl;
	//~~~~~~~~~~~~~~~~~~~~~~~~~~~~~Verify~~~~~~~~~~~~~~~~~~~~~~~~~~
	start = std::chrono::high_resolution_clock::now();

	if (!Verify_VTD(crs, Z, H, H_shares, w_shares, proofs, g, prime, n, t)) {
		std::cerr << "VTD verification failed for a valid commitment" << std::endl;
		return 1;
	}
	mpz_add_ui(H_shares[1], H_shares[1], 1);
	if (Verify_VTD(crs, Z, H, H_shares, w_shares, proofs, g, prime, n, t)) {
		std::cerr << "VTD verification accepted a tampered share commitment" << std::endl;
		return 1;
	}
	mpz_sub_ui(H_shares[1], H_shares[1], 1);
	mpz_add_ui(proofs[1].S, proofs[1].S, 1);
	if (Verify_VTD(crs, Z, H, H_shares, w_shares, proofs, g, prime, n, t)) {
		std::cerr << "VTD verification accepted a tampered proof" << std::endl;
		return 1;
	}

	end = std::chrono::high_resolution_clock::now();
	diff = end - start;
	std::cout << "Verify time: " << diff.count() << " seconds" << std::endl;

	mpz_clear(w);
	mpz_clear(g);
	mpz_clear(prime);
	mpz_clear(H);
	for (int i = 0; i <= n; i++) {
		mpz_clear(w_shares[i]);
		mpz_clear(H_shares[i]);
	}
	return 0;
}
