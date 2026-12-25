package com.example.demo.pqc;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;

/**
 * Hybrid encryption: ML-KEM agrees on a secret, HKDF turns it into an AES key, AES-GCM encrypts the message.
 * This is the recommended way to use a KEM - the KEM secret itself is never used as a cipher key.
 */
public class HybridEncryptionService {

	private static final String HKDF_INFO = "CrypticCode hybrid demo";
	private static final int AES_KEY_BYTES = 32;
	private static final int GCM_IV_LENGTH = 12;
	private static final int GCM_TAG_BITS = 128;

	private final MlKemService kemService;

	private HybridEncryptionService() {
		this.kemService = MlKemService.getInstance();
	}

	public static HybridEncryptionService getInstance() {
		return new HybridEncryptionService();
	}

	/** Sender side: needs only the receiver's public key. */
	public HybridCipherText encrypt(PublicKey receiverPublic, String plainText)
			throws GeneralSecurityException {
		KEM.Encapsulated encapsulated = kemService.encapsulate(receiverPublic);
		SecretKey aesKey = deriveAesKey(encapsulated.key());

		byte[] iv = new byte[GCM_IV_LENGTH];
		new SecureRandom().nextBytes(iv);

		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
		byte[] cipherText = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

		return new HybridCipherText(encapsulated.encapsulation(), iv, cipherText);
	}

	/** Receiver side: recovers the same AES key from the encapsulation with the private key. */
	public String decrypt(PrivateKey receiverPrivate, HybridCipherText hybridCipherText)
			throws GeneralSecurityException {
		SecretKey sharedSecret = kemService.decapsulate(receiverPrivate, hybridCipherText.encapsulation());
		SecretKey aesKey = deriveAesKey(sharedSecret);

		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(Cipher.DECRYPT_MODE, aesKey,
				new GCMParameterSpec(GCM_TAG_BITS, hybridCipherText.iv()));
		return new String(cipher.doFinal(hybridCipherText.cipherText()), StandardCharsets.UTF_8);
	}

	/** HKDF (SHA-256) stretches the shared secret into a proper 256-bit AES key. */
	private static SecretKey deriveAesKey(SecretKey sharedSecret) {
		HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
		hkdf.init(new HKDFParameters(sharedSecret.getEncoded(), null,
				HKDF_INFO.getBytes(StandardCharsets.UTF_8)));
		byte[] keyBytes = new byte[AES_KEY_BYTES];
		hkdf.generateBytes(keyBytes, 0, AES_KEY_BYTES);
		return new SecretKeySpec(keyBytes, "AES");
	}
}
