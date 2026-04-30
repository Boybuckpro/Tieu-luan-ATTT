# main.py

from aes import AES256
from rsa import RSA
from sha256 import SHA256
from signature import DigitalSignature
from utils import string_to_bytes, bytes_to_string, bytes_to_int, int_to_bytes


def main():
    print("===== SECURE MESSAGE SYSTEM =====")

    # ===== INPUT =====
    name = input("Nhập key: ")
    message = input("Nhập thông điệp: ")

    print("\n--- Khởi tạo hệ thống ---")

    # ===== KHỞI TẠO OBJECT =====
    sha = SHA256()
    aes = AES256()
    rsa = RSA()
    sig = DigitalSignature()

    # ===== TẠO KHÓA RSA =====
    print("Đang tạo cặp khóa RSA...")
    public_key, private_key = rsa.generate_keys()

    # ===== DERIVE AES KEY =====
    print("Tạo AES key...")
    aes_key_hex = sha.hash(name)  # hash trả về hex string
    aes_key = bytes.fromhex(aes_key_hex)[:32]  # lấy 256-bit

    print("AES Key:", aes_key_hex)

    # ===== CHUYỂN MESSAGE → BYTES =====
    message_bytes = string_to_bytes(message)

    # ===== KÝ SỐ =====
    print("\n--- Ký số ---")
    signature = sig.sign(message, private_key)
    print("Signature:", signature)

    # ===== MÃ HÓA AES =====
    print("\n--- Mã hóa AES ---")
    ciphertext = aes.encrypt(message_bytes, aes_key)
    print("Ciphertext:", ciphertext)

    # ===== MÃ HÓA AES KEY BẰNG RSA =====
    print("\n--- Mã hóa AES Key bằng RSA ---")
    aes_key_int = bytes_to_int(aes_key)
    encrypted_key = rsa.encrypt(aes_key_int, public_key)
    print("Encrypted AES Key:", encrypted_key)

    # ================= RECEIVER =================
    print("\n===== RECEIVER SIDE =====")

    # ===== GIẢI MÃ AES KEY =====
    print("Giải mã AES Key...")
    decrypted_key_int = rsa.decrypt(encrypted_key, private_key)
    decrypted_aes_key = int_to_bytes(decrypted_key_int, 32)

    # đảm bảo đủ 32 bytes
    decrypted_aes_key = decrypted_aes_key.rjust(32, b'\x00')

    print("Recovered AES Key:", decrypted_aes_key.hex())

    # ===== GIẢI MÃ MESSAGE =====
    print("\nGiải mã thông điệp...")
    decrypted_message_bytes = aes.decrypt(ciphertext, decrypted_aes_key)
    decrypted_message = bytes_to_string(decrypted_message_bytes)

    print("Decrypted Message:", decrypted_message)

    # ===== VERIFY SIGNATURE =====
    print("\n--- Xác minh chữ ký ---")
    is_valid = sig.verify(decrypted_message, signature, public_key)

    if is_valid:
        print("KẾT QUẢ: Chữ ký HỢP LỆ ✅")
    else:
        print("KẾT QUẢ: Chữ ký KHÔNG hợp lệ ❌")

    # ===== TEST CASE SAI =====
    print("\n--- Test thay đổi dữ liệu ---")
    fake_message = decrypted_message + " FAKE"
    is_valid_fake = sig.verify(fake_message, signature, public_key)

    if not is_valid_fake:
        print("Phát hiện thay đổi dữ liệu ✔ (Signature invalid)")
    else:
        print("Lỗi: Không phát hiện thay đổi ❌")


if __name__ == "__main__":
    main()