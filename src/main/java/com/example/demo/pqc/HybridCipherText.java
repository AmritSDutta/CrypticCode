package com.example.demo.pqc;

/**
 * Everything the receiver needs to decrypt a hybrid message.
 *
 * @param encapsulation the ML-KEM encapsulation that carries the shared secret
 * @param iv the 12-byte IV used for AES-GCM
 * @param cipherText the AES-GCM ciphertext with its authentication tag
 */
public record HybridCipherText(byte[] encapsulation, byte[] iv, byte[] cipherText) {
}
