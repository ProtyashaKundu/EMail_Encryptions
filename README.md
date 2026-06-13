
EXTENDED EXPERIMENTAL SECURITY MATRIX: METRIC 1 VALUE VALIDATION
=

----------------------------------------------------------------------
SCENARIO 0 (BASELINE): Standard Reference Message
----------------------------------------------------------------------
Computed Tag V : 2a3378f189f9fc72b484626e4330d33c  
Cipher Stream  : 56316611a45c9f168db0e4ede4425b428c284b9a570c550b...

----------------------------------------------------------------------
SCENARIO 1: Slight Plaintext Variance (Single Character Alteration)
----------------------------------------------------------------------
Computed Tag V : c3361e46e0838d6ea22ce2a47379d0f0  
Cipher Stream  : 61ce14dc16e51f2b0cd38789c2e489711ef885df71c00ad7...

----------------------------------------------------------------------
SCENARIO 2: Payload Truncation Attack (Word Boundary Cut)
----------------------------------------------------------------------
Computed Tag V : b67bc88c2012fa448032e6fe1981b509  
Cipher Stream  : 79fa20a877718c448c10ffb451...

----------------------------------------------------------------------
SCENARIO 3: Payload Extension Attack (Trailing Command Injection)
----------------------------------------------------------------------
Computed Tag V : 5e4e9d9cee6db09e94309a7e5c0c175f  
Cipher Stream  : 8f86c6f542f072119083eb5c17de2c5ce92c1295577a6b8e...

----------------------------------------------------------------------
SCENARIO 4: Metadata Spoofing Attack (Altered Headers / Static Body)
----------------------------------------------------------------------
Computed Tag V : 12a04fdb8b7c9ec0afde1c035afac3d4  
Cipher Stream  : a37f33fcf4a8f4d211486c3ca6310ff8e2a0146107c13d8a...

======================================================================
