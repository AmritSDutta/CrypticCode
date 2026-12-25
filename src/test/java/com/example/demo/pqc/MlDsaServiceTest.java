package com.example.demo.pqc;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;

public class MlDsaServiceTest {

	private final String payload = "Spring Boot 4.2.1 PQC payload";

	@Test
	public void testSignAndVerify() throws GeneralSecurityException {
		MlDsaService dsaService = MlDsaService.getInstance();
		KeyPair keyPair = dsaService.generateKeyPair();
		byte[] message = payload.getBytes(StandardCharsets.UTF_8);

		byte[] signature = dsaService.sign(keyPair.getPrivate(), message);
		System.out.println("Signature length : " + signature.length);

		Assertions.assertTrue(dsaService.verify(keyPair.getPublic(), message, signature));
	}

	@Test
	public void testTamperedPayloadIsRejected() throws GeneralSecurityException {
		MlDsaService dsaService = MlDsaService.getInstance();
		KeyPair keyPair = dsaService.generateKeyPair();
		byte[] message = payload.getBytes(StandardCharsets.UTF_8);
		byte[] signature = dsaService.sign(keyPair.getPrivate(), message);

		byte[] tampered = message.clone();
		tampered[0] ^= 1;

		Assertions.assertFalse(dsaService.verify(keyPair.getPublic(), tampered, signature));
	}

	@Test
	public void testTamperedSignatureIsRejected() throws GeneralSecurityException {
		MlDsaService dsaService = MlDsaService.getInstance();
		KeyPair keyPair = dsaService.generateKeyPair();
		byte[] message = payload.getBytes(StandardCharsets.UTF_8);
		byte[] signature = dsaService.sign(keyPair.getPrivate(), message);

		byte[] tampered = signature.clone();
		tampered[0] ^= 1;

		Assertions.assertFalse(dsaService.verify(keyPair.getPublic(), message, tampered));
	}

	@Test
	public void testSizes() throws GeneralSecurityException {
		MlDsaService dsaService = MlDsaService.getInstance();
		KeyPair keyPair = dsaService.generateKeyPair();
		byte[] message = payload.getBytes(StandardCharsets.UTF_8);

		// ML-DSA-65 sizes
		Assertions.assertEquals(3309, dsaService.sign(keyPair.getPrivate(), message).length);
		Assertions.assertEquals(1974, keyPair.getPublic().getEncoded().length);
	}
}
