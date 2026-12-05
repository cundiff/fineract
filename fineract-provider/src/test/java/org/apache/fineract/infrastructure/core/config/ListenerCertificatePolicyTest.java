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
package org.apache.fineract.infrastructure.core.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;
import org.springframework.boot.web.servlet.server.ConfigurableServletWebServerFactory;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;

class ListenerCertificatePolicyTest {

    @Test
    public void acceptsMlDsaAndStopgapLeavesAndRejectsRsa2048() throws Exception {
        // [seeded] ephemeral leaves generated in this test. They are not written into the repository.
        assertThat(ListenerCertificatePolicy.acceptable(certificate("ML-DSA", MLDSAParameterSpec.ml_dsa_65, "ML-DSA"))).isTrue();
        assertThat(ListenerCertificatePolicy.acceptable(certificate("EC", new ECGenParameterSpec("secp384r1"), "SHA384withECDSA")))
                .isTrue();
        assertThat(ListenerCertificatePolicy.acceptable(certificate("RSA", 3072, "SHA384withRSA"))).isTrue();
        assertThat(ListenerCertificatePolicy.acceptable(certificate("RSA", 3072, "SHA512withRSA"))).isTrue();
        assertThat(ListenerCertificatePolicy.acceptable(certificate("EC", new ECGenParameterSpec("secp256r1"), "SHA256withECDSA")))
                .isFalse();
        assertThat(ListenerCertificatePolicy.acceptable(certificate("EC", new ECGenParameterSpec("secp384r1"), "SHA256withECDSA")))
                .isFalse();
        X509Certificate retired = certificate("RSA", 2048, "SHA256withRSA");
        assertThat(ListenerCertificatePolicy.acceptable(retired)).isFalse();
        assertThatThrownBy(() -> ListenerCertificatePolicy.requireAcceptable(retired)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    public void retiredKeystoreIsNotTheDefault(@TempDir Path directory) throws Exception {
        assertThat(ListenerCertificatePolicyTest.class.getResource("/keystore.jks")).isNull();
        Properties main = properties("/application.properties");
        Properties test = properties("/application-test.properties");
        assertThat(main.getProperty("server.ssl.key-store")).isEqualTo("${FINERACT_SERVER_SSL_KEY_STORE:}");
        assertThat(main.getProperty("server.ssl.key-store-password")).isEqualTo("${FINERACT_SERVER_SSL_KEY_STORE_PASSWORD:}");
        assertThat(main.getProperty("server.ssl.key-store")).doesNotContain("keystore.jks");
        assertThat(test.getProperty("server.ssl.enabled")).isEqualTo("false");
        assertThat(test.getProperty("server.ssl.key-store")).isNull();

        StandardEnvironment missing = environment(Map.of("server.ssl.key-store", "", "server.ssl.key-store-password", ""));
        ListenerCertificateCustomizer customizer = new ListenerCertificateCustomizer(missing,
                ListenerCertificateCustomizer.defaultResourceLoader());
        assertThatThrownBy(() -> customizer.customize(factory())).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("RSA-2048");

        char[] password = UUID.randomUUID().toString().toCharArray();
        Path retiredStore = directory.resolve("retired.p12");
        writeKeyStore(retiredStore, password, "RSA", 2048, "SHA256withRSA");
        ListenerCertificateCustomizer retiredCustomizer = new ListenerCertificateCustomizer(
                environment(storeProperties(retiredStore, password)), ListenerCertificateCustomizer.defaultResourceLoader());
        assertThatThrownBy(() -> retiredCustomizer.customize(factory())).isInstanceOf(IllegalStateException.class);

        Path stopgap = directory.resolve("stopgap.p12");
        writeKeyStore(stopgap, password, "EC", new ECGenParameterSpec("secp384r1"), "SHA384withECDSA");
        ListenerCertificateCustomizer stopgapCustomizer = new ListenerCertificateCustomizer(environment(storeProperties(stopgap, password)),
                ListenerCertificateCustomizer.defaultResourceLoader());
        stopgapCustomizer.customize(factory());
    }

    private static Properties properties(String resource) throws Exception {
        Properties properties = new Properties();
        try (InputStream input = ListenerCertificatePolicyTest.class.getResourceAsStream(resource)) {
            assertThat(input).isNotNull();
            properties.load(input);
        }
        return properties;
    }

    private static StandardEnvironment environment(Map<String, Object> values) {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("test", values));
        return environment;
    }

    private static Map<String, Object> storeProperties(Path path, char[] password) {
        return Map.of("server.ssl.key-store", path.toUri().toString(), "server.ssl.key-store-password", new String(password),
                "server.ssl.key-store-type", "PKCS12");
    }

    private static ConfigurableServletWebServerFactory factory() {
        return new TomcatServletWebServerFactory();
    }

    private static void writeKeyStore(Path path, char[] password, String algorithm, Object parameter, String signature) throws Exception {
        KeyPair keyPair = keyPair(algorithm, parameter);
        X509Certificate certificate = sign(keyPair, signature);
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("leaf", keyPair.getPrivate(), password, new Certificate[] { certificate });
        try (var output = Files.newOutputStream(path)) {
            keyStore.store(output, password);
        }
    }

    private static X509Certificate certificate(String algorithm, Object parameter, String signature) throws Exception {
        return sign(keyPair(algorithm, parameter), signature);
    }

    private static KeyPair keyPair(String algorithm, Object parameter) throws Exception {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME);
        if (parameter instanceof Integer bits) {
            generator.initialize(bits);
        } else if (parameter != null) {
            generator.initialize((java.security.spec.AlgorithmParameterSpec) parameter);
        }
        return generator.generateKeyPair();
    }

    private static X509Certificate sign(KeyPair keyPair, String signature) throws Exception {
        X500Name name = new X500Name("CN=localhost");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
                Date.from(Instant.now().minusSeconds(60)), Date.from(Instant.now().plus(Duration.ofDays(1))), name, keyPair.getPublic());
        return new JcaX509CertificateConverter().setProvider(BouncyCastleProvider.PROVIDER_NAME).getCertificate(builder
                .build(new JcaContentSignerBuilder(signature).setProvider(BouncyCastleProvider.PROVIDER_NAME).build(keyPair.getPrivate())));
    }
}
