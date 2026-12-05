/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.fineract.gradle.service

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
import org.junit.jupiter.api.Test

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Security
import java.security.spec.ECGenParameterSpec

import static org.assertj.core.api.Assertions.assertThat

class GpgServiceTest {

    @Test
    void releaseSignatureUsesSha512() {
        // [seeded] ephemeral keys. They are not written into the repository.
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider())
        }

        assertHash(ec384())
        assertHash(rsa3072())
    }

    private static void assertHash(JcaPGPKeyPair keyPair) {
        PGPSignatureGenerator generator = new PGPSignatureGenerator(GpgService.contentSigner(keyPair.getPublicKey()))
        generator.init(PGPSignature.BINARY_DOCUMENT, keyPair.getPrivateKey())
        generator.update("release".getBytes("UTF-8"))
        PGPSignature signature = generator.generate()
        assertThat(signature.getHashAlgorithm()).isEqualTo(PGPUtil.SHA512)
        assertThat(signature.getHashAlgorithm()).isNotEqualTo(PGPUtil.SHA1)
    }

    private static JcaPGPKeyPair ec384() {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
        generator.initialize(new ECGenParameterSpec("secp384r1"))
        KeyPair keyPair = generator.generateKeyPair()
        return new JcaPGPKeyPair(PublicKeyAlgorithmTags.ECDSA, keyPair, new Date())
    }

    private static JcaPGPKeyPair rsa3072() {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME)
        generator.initialize(3072)
        KeyPair keyPair = generator.generateKeyPair()
        return new JcaPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, keyPair, new Date())
    }
}
