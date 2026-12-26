from os import urandom
from hashlib import sha3_256, shake_256
from kyber_py.ml_kem import ML_KEM_768
import x25519

# Implementation of CuKEM+ (https://eprint.iacr.org/2025/1862) combining K-PKE of ML-KEM-768 and X25519

# kyber_py.ml_kem from https://github.com/GiacomoPope/kyber-py/tree/main
# x25519 from https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html#name-x25519py

# M for ML-KEM 
# X for X25519

# PRF f with key space {0, 1}^lambda -> {0, 1}^n
# Hash Function G: M -> R modelled as a RO
# Hash Function, KDF H: {0, 1}^* -> {0, 1}^n  modelled as a RO

# n will be 256

# Need for domain separation?

# s is the key to f

def G32(m):
    return sha3_256(m).digest()

def H96(m):
    return sha3_256(m).digest()

def f1152(m):
    return shake_256(m).digest(32)

def KeyGen_derand(coins):
    assert len(coins) == 32*3

    d = coins[:32]
    pkM, skM  = ML_KEM_768._k_pke_keygen(d)

    skX = coins[32:64]
    pkX = x25519.X(skX, x25519.BASE)

    s = coins[64:]

    pk, sk = (pkM, pkX), (skM, pkM, skX, s) # added pkM to sk to be available in Decaps

    return sk, pk

def KeyGen():
    return KeyGen_derand(urandom(32*3))

def Encaps_derand(pk, coins):
    assert len(coins) == 64 #32*2

    (pkM, pkX) = pk

    m = coins[:32]

    r = G32(m) # r needs to be 32 bytes according to FIPS 203

    cM = ML_KEM_768._k_pke_encrypt(pkM, m, r)

    ske = coins[32:]

    cX = x25519.X(ske, x25519.BASE) 
    ssX = x25519.X(ske, pkX)        

    c = (cM, cX) 

    ss = H96(m + ssX + cX) 

    return ss, c

def Encaps(pk):
    return Encaps_derand(pk, urandom(64))

def Decaps(sk, c):
    (skM, pkM, skX, s) = sk
    (cM, cX) = c

    m = ML_KEM_768._k_pke_decrypt(skM, cM)
    r = G32(m)

    if ML_KEM_768._k_pke_encrypt(pkM, m, r) != cM:
        return f1152(s + cM + cX) 

    ssX = x25519.X(skX, cX)

    ss = H96(m + ssX + cX)

    return ss


