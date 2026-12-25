package com.example.demo.pqc;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;
import java.security.KeyPair;

public class HybridEncryptionServiceTest {

	private final String toBeEncrypted = "Nice to see you there, post-quantum";

	@Test
	public void testRoundTrip() throws GeneralSecurityException {
		HybridEncryptionService service = HybridEncryptionService.getInstance();
		KeyPair receiverKeys = MlKemService.getInstance().generateKeyPair();

		HybridCipherText encrypted = service.encrypt(receiverKeys.getPublic(), toBeEncrypted);
		String decrypted = service.decrypt(receiverKeys.getPrivate(), encrypted);

		Assertions.assertEquals(toBeEncrypted, decrypted);
	}

	@Test
	public void testTamperedCipherTextIsRejected() throws GeneralSecurityException {
		HybridEncryptionService service = HybridEncryptionService.getInstance();
		KeyPair receiverKeys = MlKemService.getInstance().generateKeyPair();
		HybridCipherText encrypted = service.encrypt(receiverKeys.getPublic(), toBeEncrypted);

		byte[] tampered = encrypted.cipherText().clone();
		tampered[tampered.length - 1] ^= 1;
		HybridCipherText altered = new HybridCipherText(encrypted.encapsulation(), encrypted.iv(), tampered);

		Assertions.assertThrows(javax.crypto.AEADBadTagException.class,
				() -> service.decrypt(receiverKeys.getPrivate(), altered));
	}
}
