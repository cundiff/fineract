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

import java.io.InputStream;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Locale;
import java.util.Objects;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.boot.web.servlet.server.ConfigurableServletWebServerFactory;
import org.springframework.core.env.Environment;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;

/**
 * Checks the listener leaf before the connector starts. JDK 21 SunJSSE cannot present an ML-DSA certificate, so an
 * operator-supplied P-384 or RSA-3072 leaf is the stopgap. The retired RSA-2048 keystore is not a default.
 */
@Component
@ConditionalOnProperty(prefix = "server.ssl", name = "enabled", havingValue = "true", matchIfMissing = true)
public class ListenerCertificateCustomizer implements WebServerFactoryCustomizer<ConfigurableServletWebServerFactory> {

    static final String REQUIRED_LEAF = "Set FINERACT_SERVER_SSL_KEY_STORE and FINERACT_SERVER_SSL_KEY_STORE_PASSWORD to an operator keystore. "
            + "The leaf must be ML-DSA when the JSSE provider can present it, otherwise P-384 with SHA-384 or RSA-3072 with SHA-384 or SHA-512. "
            + "The retired RSA-2048 keystore is not used.";

    private final Environment environment;
    private final ResourceLoader resourceLoader;

    public ListenerCertificateCustomizer(final Environment environment, final ResourceLoader resourceLoader) {
        this.environment = environment;
        this.resourceLoader = resourceLoader;
    }

    @Override
    public void customize(final ConfigurableServletWebServerFactory factory) {
        Objects.requireNonNull(factory, "factory");
        String location = environment.getProperty("server.ssl.key-store", "");
        String password = environment.getProperty("server.ssl.key-store-password", "");
        if (location.isBlank() || password.isBlank()) {
            throw new IllegalStateException(REQUIRED_LEAF);
        }
        String configuredType = environment.getProperty("server.ssl.key-store-type", "");
        try {
            Resource resource = resourceLoader.getResource(location);
            KeyStore keyStore = KeyStore.getInstance(storeType(location, configuredType));
            try (InputStream input = resource.getInputStream()) {
                keyStore.load(input, password.toCharArray());
            }
            boolean foundLeaf = false;
            var aliases = keyStore.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (!keyStore.isKeyEntry(alias)) {
                    continue;
                }
                Certificate[] chain = keyStore.getCertificateChain(alias);
                Certificate leaf = chain != null && chain.length > 0 ? chain[0] : keyStore.getCertificate(alias);
                if (leaf instanceof X509Certificate x509Certificate) {
                    ListenerCertificatePolicy.requireAcceptable(x509Certificate);
                    foundLeaf = true;
                }
            }
            if (!foundLeaf) {
                throw new IllegalStateException(REQUIRED_LEAF);
            }
        } catch (IllegalStateException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalStateException(REQUIRED_LEAF, exception);
        }
    }

    private static String storeType(final String location, final String configuredType) {
        if (!configuredType.isBlank()) {
            return configuredType;
        }
        String lower = location.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".p12") || lower.endsWith(".pfx")) {
            return "PKCS12";
        }
        return KeyStore.getDefaultType();
    }

    static ResourceLoader defaultResourceLoader() {
        return new DefaultResourceLoader();
    }
}
