#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include "aes_gcm_siv.hpp"

int main() {
    // 256-bit symmetric key configuration mockup
    std::vector<uint8_t> secret_key = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
        0x17, 0x18, 0x19, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x30, 0x31, 0x32
    };
    std::vector<uint8_t> execution_nonce = {0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60};

    
    std::string headers_data = "To: receiver@cryptindo.org; From: sender@cryptindo.org; Date: 2026-06-13";
    std::string body_data = "Modular encapsulation validation run testing unrolled cipher operations.";

    std::vector<uint8_t> email_headers(headers_data.begin(), headers_data.end());
    std::vector<uint8_t> email_body(body_data.begin(), body_data.end());

    std::cout << "=== Initializing Modular SIV Runtime Engine ===" << std::endl;

    try {
        AES_GCM_SIV_256 engine(secret_key);

        // Step 1: Encrypt Pipeline Execution
        auto [ciphertext, v_tag] = engine.encrypt(email_headers, email_body, execution_nonce);

        std::cout << "Encrypted Ciphertext (Hex): ";
        for (size_t i = 0; i < 20; ++i) std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)ciphertext[i];
        std::cout << "..." << std::endl;

        std::cout << "Generated Tag/IV Vector V (Hex): ";
        for (uint8_t byte : v_tag) std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)byte;
        std::cout << "\n\n";

        // Step 2: Decrypt and Authenticate Validation Run
        std::cout << "=== Initializing Authentication Validation Gate ===" << std::endl;
        std::vector<uint8_t> plaintext_recovered = engine.decrypt(email_headers, ciphertext, execution_nonce, v_tag);

        std::string final_output(plaintext_recovered.begin(), plaintext_recovered.end());
        std::cout << "Decryption Cleared! Restored Payload:\n\"" << final_output << "\"\n";

    } catch (const std::exception& e) {
        std::cerr << "Pipeline integration error: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
