package com.example.demo.pqc;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;

public class MlKemServiceTest {

	@Test
	public void testBothSidesGetTheSameSecret() throws GeneralSecurityException {
		MlKemService kemService = MlKemService.getInstance();
		KeyPair receiverKeys = kemService.generateKeyPair();

		KEM.Encapsulated encapsulated = kemService.encapsulate(receiverKeys.getPublic());
		SecretKey receiverSecret = kemService.decapsulate(receiverKeys.getPrivate(),
				encapsulated.encapsulation());

		System.out.println("Encapsulation length : " + encapsulated.encapsulation().length);
		System.out.println("Secret length : " + receiverSecret.getEncoded().length);
		Assertions.assertArrayEquals(encapsulated.key().getEncoded(), receiverSecret.getEncoded());
	}

	@Test
	public void testSizes() throws GeneralSecurityException {
		MlKemService kemService = MlKemService.getInstance();
		KeyPair receiverKeys = kemService.generateKeyPair();
		KEM.Encapsulated encapsulated = kemService.encapsulate(receiverKeys.getPublic());

		// ML-KEM-768 sizes
		Assertions.assertEquals(1088, encapsulated.encapsulation().length);
		Assertions.assertEquals(32, encapsulated.key().getEncoded().length);
	}

	@Test
	public void testWrongPrivateKeyDoesNotRevealTheSecret() throws GeneralSecurityException {
		MlKemService kemService = MlKemService.getInstance();
		KeyPair receiverKeys = kemService.generateKeyPair();
		KeyPair otherKeys = kemService.generateKeyPair();

		KEM.Encapsulated encapsulated = kemService.encapsulate(receiverKeys.getPublic());

		byte[] wrongSecret = null;
		try {
			wrongSecret = kemService.decapsulate(otherKeys.getPrivate(),
					encapsulated.encapsulation()).getEncoded();
		} catch (GeneralSecurityException e) {
			// the provider may reject the decapsulation instead - also acceptable
		}
		if (wrongSecret != null) {
			Assertions.assertFalse(MessageDigest.isEqual(encapsulated.key().getEncoded(), wrongSecret));
		}
	}
}
