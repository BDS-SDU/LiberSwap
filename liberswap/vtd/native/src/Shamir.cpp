#include "Shamir.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <gmp.h>
#include <util.h>
#include <vector>



void generate_polynomial(int degree, mpz_t secret, mpz_t prime, mpz_t* coefficients ) {
    mpz_mod(coefficients[0], secret, prime);
    for (int i = 1; i <= degree; i++) {
        generate_random(coefficients[i], 100);
        mpz_mod(coefficients[i], coefficients[i], prime);
    }
}

 
void evaluate_polynomial(int degree, mpz_t* coefficients, int x, mpz_t prime , mpz_t result) {
    mpz_set_ui(result, 0);//result = 0
    for (int i = degree; i >= 0; i--) {
        mpz_mul_ui(result, result, x);//result = result * x
        mpz_add(result, result, coefficients[i]);//result = result + coefficients[i]
    }
    mpz_mod(result, result, prime);//result = result%prime
 }


void generate_shares(int n, int t, mpz_t secret, mpz_t prime, mpz_t* shares) {
    if (n <= 0 || t <= 0 || t > n || mpz_cmp_ui(prime, 2) < 0) {
        return;
    }

    std::vector<mpz_t> coefficients(t);  
    for (int i = 0; i < t; i++) {
        mpz_init(coefficients[i]);  
    }

    mpz_t result;
    mpz_init(result);

    generate_polynomial(t - 1, secret, prime, coefficients.data());
    for (int i = 1; i <= n; i++) {
        evaluate_polynomial(t - 1, coefficients.data(), i, prime, result);
        mpz_set(shares[i], result);
    }
    mpz_clear(result);
    for (int i = 0; i < t; i++) {
        mpz_clear(coefficients[i]);  
    }
}

void recover_secret(int t, int* x, mpz_t* y, mpz_t prime ,mpz_t recover_secret) {
    mpz_set_ui(recover_secret, 0);
    if (t <= 0 || mpz_cmp_ui(prime, 2) < 0) {
        return;
    }

    mpz_t numerator, denominator, inverse, term, difference;
    mpz_inits(numerator, denominator, inverse, term, difference, NULL);
    for (int i = 1; i <= t; i++) {
        mpz_set_ui(numerator, 1);
        mpz_set_ui(denominator, 1);
        for (int j = 1; j <= t; j++) {
            if (i == j) {
                continue;
            }
            mpz_mul_si(numerator, numerator, -x[j]);
            mpz_mod(numerator, numerator, prime);
            mpz_set_si(difference, static_cast<long>(x[i]) - static_cast<long>(x[j]));
            mpz_mul(denominator, denominator, difference);
            mpz_mod(denominator, denominator, prime);
        }
        if (mpz_invert(inverse, denominator, prime) == 0) {
            mpz_set_ui(recover_secret, 0);
            break;
        }
        mpz_mul(term, numerator, inverse);
        mpz_mul(term, term, y[i]);
        mpz_mod(term, term, prime);
        mpz_add(recover_secret, recover_secret, term);
        mpz_mod(recover_secret, recover_secret, prime);
    }
    mpz_clears(numerator, denominator, inverse, term, difference, NULL);
}
