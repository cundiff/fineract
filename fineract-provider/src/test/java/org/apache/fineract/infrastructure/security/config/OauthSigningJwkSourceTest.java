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
package org.apache.fineract.infrastructure.security.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadata;

class OauthSigningJwkSourceTest {

    @Test
    public void signingKeyStaysP384AcrossLoads(@TempDir Path directory) throws Exception {
        // [seeded] ephemeral signing key in a temporary directory, not in the repository.
        assertThat(Arrays.stream(SignatureAlgorithm.values()).map(SignatureAlgorithm::getName)).doesNotContain("ML-DSA").contains("ES384");
        Path keyFile = directory.resolve("oauth-es384.jwkset");

        JWKSource<com.nimbusds.jose.proc.SecurityContext> first = OauthSigningJwkSource.load(keyFile);
        JWKSource<com.nimbusds.jose.proc.SecurityContext> second = OauthSigningJwkSource.load(keyFile);
        ECKey firstKey = select(first);
        ECKey secondKey = select(second);

        assertThat(firstKey.getKeyID()).isEqualTo(secondKey.getKeyID());
        assertThat(firstKey.getCurve()).isEqualTo(Curve.P_384);
        assertThat(firstKey.getAlgorithm()).isEqualTo(JWSAlgorithm.ES384);
        assertThat(firstKey.getD()).isEqualTo(secondKey.getD());
        assertThat(keyFile).isRegularFile();

        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES384).keyID(firstKey.getKeyID()).build(),
                new JWTClaimsSet.Builder().subject("user").build());
        jwt.sign(new ECDSASigner(firstKey));
        assertThat(jwt.verify(new ECDSAVerifier(firstKey.toPublicJWK()))).isTrue();
    }

    @Test
    public void rejectsRsa2048AndNarrowsDpop(@TempDir Path directory) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        java.security.KeyPair keyPair = generator.generateKeyPair();
        RSAKey rsaKey = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic()).privateKey((RSAPrivateKey) keyPair.getPrivate())
                .keyID("retired").algorithm(JWSAlgorithm.RS256).build();
        Path keyFile = directory.resolve("rsa.jwkset");
        Files.writeString(keyFile, new JWKSet(rsaKey).toString(false));
        assertThatThrownBy(() -> OauthSigningJwkSource.load(keyFile)).isInstanceOf(IllegalStateException.class);

        OAuth2AuthorizationServerMetadata.Builder builder = OAuth2AuthorizationServerMetadata.builder().issuer("https://issuer.example")
                .authorizationEndpoint("https://issuer.example/oauth2/authorize").tokenEndpoint("https://issuer.example/oauth2/token")
                .responseType("code");
        builder.dPoPSigningAlgorithms(algorithms -> {
            algorithms.add("RS256");
            algorithms.add("RS384");
            algorithms.add("ES256");
            algorithms.add("ES384");
        });
        OauthSigningJwkSource.advertiseEs384(builder);
        assertThat(OauthSigningJwkSource.advertisedAlgorithms(builder.build())).containsExactly("ES384");
    }

    private static ECKey select(JWKSource<com.nimbusds.jose.proc.SecurityContext> source) throws Exception {
        JWKSelector selector = new JWKSelector(new JWKMatcher.Builder().keyType(com.nimbusds.jose.jwk.KeyType.EC).build());
        return source.get(selector, null).get(0).toECKey();
    }
}
