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

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.text.ParseException;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadata;

/**
 * Nimbus {@link JWKSource} for a P-384 key. Nimbus 10.0.2 and spring-authorization-server 1.5.6 have no ML-DSA
 * signature algorithm, so the stopgap is ES384. The key file lives outside the repository and is reused across
 * restarts.
 */
public final class OauthSigningJwkSource {

    public static final JWSAlgorithm ALGORITHM = JWSAlgorithm.ES384;
    public static final String CURVE_NAME = "secp384r1";

    private OauthSigningJwkSource() {}

    public static JWKSource<SecurityContext> load(final Path path) throws IOException, ParseException {
        JWKSet jwkSet = Files.exists(path) ? JWKSet.parse(Files.readString(path)) : create(path);
        JWK jwk = jwkSet.getKeys().size() == 1 ? jwkSet.getKeys().get(0) : null;
        if (!(jwk instanceof ECKey ecKey) || !Curve.P_384.equals(ecKey.getCurve()) || !ALGORITHM.equals(ecKey.getAlgorithm())
                || !ecKey.isPrivate()) {
            throw new IllegalStateException("OAuth signing key must be a private P-384 key with ES384.");
        }
        return new ImmutableJWKSet<>(jwkSet);
    }

    public static void advertiseEs384(final OAuth2AuthorizationServerMetadata.Builder builder) {
        builder.dPoPSigningAlgorithms(algorithms -> {
            algorithms.clear();
            algorithms.add(ALGORITHM.getName());
        });
    }

    private static JWKSet create(final Path path) throws IOException {
        try {
            Path parent = path.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(CURVE_NAME));
            KeyPair keyPair = generator.generateKeyPair();
            ECKey key = new ECKey.Builder(Curve.P_384, (ECPublicKey) keyPair.getPublic()).privateKey((ECPrivateKey) keyPair.getPrivate())
                    .keyID(UUID.randomUUID().toString()).algorithm(ALGORITHM).build();
            JWKSet jwkSet = new JWKSet(key);
            Files.writeString(path, jwkSet.toString(false));
            restrictToOwner(path);
            return jwkSet;
        } catch (IOException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalStateException("Could not create the OAuth signing key.", exception);
        }
    }

    private static void restrictToOwner(final Path path) {
        try {
            Files.setPosixFilePermissions(path, Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystems keep the platform default.
        }
    }

    public static List<String> advertisedAlgorithms(final OAuth2AuthorizationServerMetadata metadata) {
        return metadata.getDPoPSigningAlgorithms();
    }
}
