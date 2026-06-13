#ifndef AES_GCM_SIV_HPP
#define AES_GCM_SIV_HPP

#include <vector>
#include <utility>
#include <cstdint>

class AES_GCM_SIV_256 {
private:
    std::vector<uint8_t> master_key;
    void handle_openssl_error();
    void derive_keys(const std::vector<uint8_t>& nonce, std::vector<uint8_t>& k_hash, std::vector<uint8_t>& k_enc);
    std::vector<uint8_t> polyval(const std::vector<uint8_t>& k_hash, const std::vector<uint8_t>& data);

public:
   
    explicit AES_GCM_SIV_256(const std::vector<uint8_t>& key);

    std::pair<std::vector<uint8_t>, std::vector<uint8_t>> encrypt(
        const std::vector<uint8_t>& aad, 
        const std::vector<uint8_t>& plaintext, 
        const std::vector<uint8_t>& nonce
    );

    
    std::vector<uint8_t> decrypt(
        const std::vector<uint8_t>& aad, 
        const std::vector<uint8_t>& ciphertext, 
        const std::vector<uint8_t>& nonce, 
        const std::vector<uint8_t>& v_tag
    );
};

#endif // AES_GCM_SIV_HPP
