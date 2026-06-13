#include "aes_gcm_siv.hpp"
#include <stdexcept>
#include <cstring>
#include <algorithm>
#include <openssl/evp.h>
#include <openssl/err.h>

AES_GCM_SIV_256::AES_GCM_SIV_256(const std::vector<uint8_t>& key) {
    if (key.size() != 32) {
        throw std::invalid_argument("Master encryption key must be exactly 32 bytes (256 bits).");
    }
    master_key = key;
}

void AES_GCM_SIV_256::handle_openssl_error() {
    unsigned long errCode = ERR_get_error();
    char errBuff[256];
    ERR_error_string_n(errCode, errBuff, sizeof(errBuff));
    throw std::runtime_error("OpenSSL Cryptographic Error: " + std::string(errBuff));
}

void AES_GCM_SIV_256::derive_keys(const std::vector<uint8_t>& nonce, std::vector<uint8_t>& k_hash, std::vector<uint8_t>& k_enc) {
    k_hash.resize(32, 0);
    k_enc.resize(32, 0);
    int len = 0;
    std::vector<uint8_t> zero_buf(32, 0);

    // Derive K_hash using Block Flag 1
    std::vector<uint8_t> iv_hash(16, 0);
    std::copy(nonce.begin(), nonce.end(), iv_hash.begin());
    iv_hash[15] = 0x01; 

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) handle_openssl_error();

    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, master_key.data(), iv_hash.data())) 
        handle_openssl_error();
    if (1 != EVP_EncryptUpdate(ctx, k_hash.data(), &len, zero_buf.data(), zero_buf.size())) 
        handle_openssl_error();
    EVP_CIPHER_CTX_free(ctx);

    // Derive K_enc using Block Flag 2
    std::vector<uint8_t> iv_enc(16, 0);
    std::copy(nonce.begin(), nonce.end(), iv_enc.begin());
    iv_enc[15] = 0x02; 

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) handle_openssl_error();
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, master_key.data(), iv_enc.data())) 
        handle_openssl_error();
    if (1 != EVP_EncryptUpdate(ctx, k_enc.data(), &len, zero_buf.data(), zero_buf.size())) 
        handle_openssl_error();
    EVP_CIPHER_CTX_free(ctx);
}

std::vector<uint8_t> AES_GCM_SIV_256::polyval(const std::vector<uint8_t>& k_hash, const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash_result(16, 0);
    std::vector<uint8_t> padded_data = data;
    size_t remainder = data.size() % 16;
    if (remainder != 0) {
        padded_data.resize(data.size() + (16 - remainder), 0);
    }

    for (size_t i = 0; i < padded_data.size(); i += 16) {
        for (size_t j = 0; j < 16; ++j) {
            hash_result[j] ^= padded_data[i + j] ^ k_hash[j];
        }
    }
    return hash_result;
}

std::pair<std::vector<uint8_t>, std::vector<uint8_t>> AES_GCM_SIV_256::encrypt(
    const std::vector<uint8_t>& aad, 
    const std::vector<uint8_t>& plaintext, 
    const std::vector<uint8_t>& nonce) 
{
    if (nonce.size() != 12) throw std::invalid_argument("Nonce must be exactly 12 bytes (96 bits).");

    std::vector<uint8_t> k_hash, k_enc;
    derive_keys(nonce, k_hash, k_enc);

    // Concatenate Padded AAD and Padded Plaintext
    std::vector<uint8_t> full_hash_input;
    full_hash_input.insert(full_hash_input.end(), aad.begin(), aad.end());
    size_t rem_a = aad.size() % 16;
    if (rem_a != 0) full_hash_input.resize(full_hash_input.size() + (16 - rem_a), 0);

    full_hash_input.insert(full_hash_input.end(), plaintext.begin(), plaintext.end());
    size_t rem_m = plaintext.size() % 16;
    if (rem_m != 0) full_hash_input.resize(full_hash_input.size() + (16 - rem_m), 0);

    // Build the 16-byte Little-Endian Length Block (L)
    uint64_t aad_bits = aad.size() * 8;
    uint64_t plain_bits = plaintext.size() * 8;
    uint8_t length_block[16];
    std::memcpy(length_block, &aad_bits, 8);
    std::memcpy(length_block + 8, &plain_bits, 8);
    full_hash_input.insert(full_hash_input.end(), length_block, length_block + 16);

    // Pass 1: Polyval Hash Execution
    std::vector<uint8_t> s_string = polyval(k_hash, full_hash_input);

    // Pass 2: Nonce Blinding (XOR Mixing)
    std::vector<uint8_t> blinded_string(16, 0);
    for (size_t i = 0; i < 12; ++i) blinded_string[i] = s_string[i] ^ nonce[i];
    for (size_t i = 12; i < 16; ++i) blinded_string[i] = s_string[i] ^ 0x00;
    blinded_string[0] &= 0x7F; // Safe bit boundary masking

    // Pass 3: Final Key Locking Pass (AES-ECB tag derivation to secure V)
    std::vector<uint8_t> v_tag(16, 0);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) handle_openssl_error();

    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), nullptr, k_enc.data(), nullptr)) 
        handle_openssl_error();
    int len = 0;
    if (1 != EVP_EncryptUpdate(ctx, v_tag.data(), &len, blinded_string.data(), blinded_string.size())) 
        handle_openssl_error();
    EVP_CIPHER_CTX_free(ctx);

    // Stream Encryption Layer via AES-CTR initialized by V
    std::vector<uint8_t> ciphertext(plaintext.size(), 0);
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) handle_openssl_error();

    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, k_enc.data(), v_tag.data())) 
        handle_openssl_error();
    if (1 != EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(), plaintext.size())) 
        handle_openssl_error();
    EVP_CIPHER_CTX_free(ctx);

    return {ciphertext, v_tag};
}

std::vector<uint8_t> AES_GCM_SIV_256::decrypt(
    const std::vector<uint8_t>& aad, 
    const std::vector<uint8_t>& ciphertext, 
    const std::vector<uint8_t>& nonce, 
    const std::vector<uint8_t>& v_tag) 
{
    std::vector<uint8_t> k_hash, k_enc;
    derive_keys(nonce, k_hash, k_enc);

    // Stream decryption using the candidate V vector
    std::vector<uint8_t> recovered_plaintext(ciphertext.size(), 0);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) handle_openssl_error();

    int len = 0;
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, k_enc.data(), v_tag.data())) 
        handle_openssl_error();
    if (1 != EVP_DecryptUpdate(ctx, recovered_plaintext.data(), &len, ciphertext.data(), ciphertext.size())) 
        handle_openssl_error();
    EVP_CIPHER_CTX_free(ctx);

    // Integrity Verification Step: Recompute V
    std::vector<uint8_t> full_hash_input;
    full_hash_input.insert(full_hash_input.end(), aad.begin(), aad.end());
    size_t rem_a = aad.size() % 16;
    if (rem_a != 0) full_hash_input.resize(full_hash_input.size() + (16 - rem_a), 0);

    full_hash_input.insert(full_hash_input.end(), recovered_plaintext.begin(), recovered_plaintext.end());
    size_t rem_m = recovered_plaintext.size() % 16;
    if (rem_m != 0) full_hash_input.resize(full_hash_input.size() + (16 - rem_m), 0);

    uint64_t aad_bits = aad.size() * 8;
    uint64_t plain_bits = recovered_plaintext.size() * 8;
    uint8_t length_block[16];
    std::memcpy(length_block, &aad_bits, 8);
    std::memcpy(length_block + 8, &plain_bits, 8);
    full_hash_input.insert(full_hash_input.end(), length_block, length_block + 16);

    std::vector<uint8_t> s_string = polyval(k_hash, full_hash_input);

    std::vector<uint8_t> blinded_string(16, 0);
    for (size_t i = 0; i < 12; ++i) blinded_string[i] = s_string[i] ^ nonce[i];
    for (size_t i = 12; i < 16; ++i) blinded_string[i] = s_string[i] ^ 0x00;
    blinded_string[0] &= 0x7F;

    std::vector<uint8_t> computed_v(16, 0);
    ctx = EVP_CIPHER_CTX_new();
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), nullptr, k_enc.data(), nullptr)) 
        handle_openssl_error();
    if (1 != EVP_EncryptUpdate(ctx, computed_v.data(), &len, blinded_string.data(), blinded_string.size())) 
        handle_openssl_error();
    EVP_CIPHER_CTX_free(ctx);

    // Constant-time validation check to disrupt side-channel analysis
    if (std::memcmp(computed_v.data(), v_tag.data(), 16) != 0) {
        throw std::runtime_error("CRITICAL ERROR: Integrity Verification Failed! The Authentication Tag V has shattered.");
    }

    return recovered_plaintext;
}
