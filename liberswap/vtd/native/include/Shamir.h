#pragma once
#include <gmp.h>
#ifndef __Shamir__
#define __Shamir__


// Generate a polynomial, the coefficients of the polynomial are stored in the coefficients array, the coefficient of the first term is secret, and the coefficients of the subsequent terms are random numbers
void generate_polynomial(int degree, mpz_t secret, mpz_t prime, mpz_t* coefficients );

// Evaluate the value of the polynomial, x is the independent variable, prime is a large prime number, the exponent of x for each term is i, and the coefficient is coefficients[i]
void evaluate_polynomial(int degree, mpz_t* coefficients, int x, mpz_t prime, mpz_t result);

// Generate shares, n is the number of shares, t is the threshold value, secret is the secret, prime is a large prime number, and shares are stored in the shares array
void generate_shares(int n, int t, mpz_t secret, mpz_t prime, mpz_t* shares);

// Recover the secret, t is the threshold value, x is the independent variable, y is the dependent variable, prime is a large prime number
void recover_secret(int t, int* x, mpz_t* y, mpz_t prime, mpz_t recover_secret);
#endif
