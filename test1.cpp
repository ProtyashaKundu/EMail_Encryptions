#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <iomanip>
#include "aes_gcm_siv.hpp"

void print_scenario_result(const std::string& scenario_num, const std::string& description, const std::vector<uint8_t>& tag, const std::vector<uint8_t>& cipher) 
{
    std::cout << "\n----------------------------------------------------------------------" << std::endl;
    std::cout << "SCENARIO " << scenario_num << ": " << description << std::endl;
    std::cout << "----------------------------------------------------------------------" << std::endl;
    
    std::cout << "Computed Tag V : ";
    for (uint8_t byte : tag) std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)byte;
    std::cout << std::endl;
    
    std::cout << "Cipher Stream  : ";
    size_t limit = std::min(static_cast<size_t>(24), cipher.size());
    for (size_t i = 0; i < limit; ++i) 
    	std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)cipher[i];
    std::cout << "..." << std::endl;
}

int main() 
{
    
    std::vector<uint8_t> secret_key =
    {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
        0x17, 0x18, 0x19, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x30, 0x31, 0x32
    };
    
    // FORCED STATIC NONCE FOR ALL TESTS 
    std::vector<uint8_t> frozen_nonce = {0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60};

    AES_GCM_SIV_256 engine(secret_key);

    std::cout << "======================================================================" << std::endl;
    std::cout << "EXTENDED EXPERIMENTAL SECURITY MATRIX: METRIC 1 VALUE VALIDATION" << std::endl;
    std::cout << "======================================================================" << std::endl;

    // ------------------------------------------------------------------
    // BASELINE STATE: Reference Transmission
    // ------------------------------------------------------------------
    std::string base_hdr = "To: hr@cryptindo.org; From: ceo@cryptindo.org";
    std::string base_body = "Approve bonus payout vector.";
    std::vector<uint8_t> h_base(base_hdr.begin(), base_hdr.end());
    std::vector<uint8_t> b_base(base_body.begin(), base_body.end());

    auto [c_base, v_base] = engine.encrypt(h_base, b_base, frozen_nonce);
    print_scenario_result("0 (BASELINE)", "Standard Reference Message", v_base, c_base);

    // ------------------------------------------------------------------
    // SCENARIO 1: Semantic Bit-Flip (Single Character Attack)
    // ------------------------------------------------------------------
   
    std::string s1_body = "Approve bonus payout vector!"; 
    std::vector<uint8_t> b_s1(s1_body.begin(), s1_body.end());

    auto [c_s1, v_s1] = engine.encrypt(h_base, b_s1, frozen_nonce);
    print_scenario_result("1", "Slight Plaintext Variance (Single Character Alteration)", v_s1, c_s1);

    // ------------------------------------------------------------------
    // SCENARIO 2: Boundary Truncation Attack
    // ------------------------------------------------------------------
    
    std::string s2_body = "Approve bonus"; 
    std::vector<uint8_t> b_s2(s2_body.begin(), s2_body.end());

    auto [c_s2, v_s2] = engine.encrypt(h_base, b_s2, frozen_nonce);
    print_scenario_result("2", "Payload Truncation Attack (Word Boundary Cut)", v_s2, c_s2);

    // ------------------------------------------------------------------
    // SCENARIO 3: Internal Context Extension (Appended Exploit Injection)
    // ------------------------------------------------------------------
    
    std::string s3_body = "Approve bonus payout vector. Terminate employee 901."; 
    std::vector<uint8_t> b_s3(s3_body.begin(), s3_body.end());

    auto [c_s3, v_s3] = engine.encrypt(h_base, b_s3, frozen_nonce);
    print_scenario_result("3", "Payload Extension Attack (Trailing Command Injection)", v_s3, c_s3);

    // ------------------------------------------------------------------
    // SCENARIO 4: Metadata Spoofing (Header Swapping / Identity Hijack)
    // ------------------------------------------------------------------
    
    std::string s4_hdr = "To: hr@cryptindo.org; From: attacker@cryptindo.org"; 
    std::vector<uint8_t> h_s4(s4_hdr.begin(), s4_hdr.end());

    auto [c_s4, v_s4] = engine.encrypt(h_s4, b_base, frozen_nonce);
    print_scenario_result("4", "Metadata Spoofing Attack (Altered Headers / Static Body)", v_s4, c_s4);

    std::cout << "\n======================================================================" << std::endl;
    return 0;
}
