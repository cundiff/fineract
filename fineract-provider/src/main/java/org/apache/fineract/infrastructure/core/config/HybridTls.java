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

import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.Security;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.BCSSLEngine;
import org.bouncycastle.jsse.BCSSLParameters;
import org.bouncycastle.jsse.BCSSLSocket;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;

/**
 * Server connector TLS 1.3 settings. The named groups are the hybrid X25519MLKEM768 group, then secp384r1 for a peer
 * that cannot do ML-KEM. Classical-only groups are not offered.
 */
public final class HybridTls {

    public static final String PROTOCOL = "TLSv1.3";
    public static final String HYBRID_GROUP = "X25519MLKEM768";
    public static final String FALLBACK_GROUP = "secp384r1";
    public static final String PROVIDER_NAME = "FineractHybridTls";

    private HybridTls() {}

    public static String[] protocols() {
        return new String[] { PROTOCOL };
    }

    public static String[] namedGroups() {
        return new String[] { HYBRID_GROUP, FALLBACK_GROUP };
    }

    public static void installServerProvider() {
        ensureLibraries();
        synchronized (HybridTls.class) {
            if (Security.getProvider(PROVIDER_NAME) == null) {
                Security.insertProviderAt(new HybridTlsProvider(), 1);
            }
        }
    }

    public static void removeServerProvider() {
        Security.removeProvider(PROVIDER_NAME);
    }

    public static SSLContext serverContext(KeyManager[] keyManagers, TrustManager[] trustManagers) throws GeneralSecurityException {
        ensureLibraries();
        SSLContext context = SSLContext.getInstance("TLS", new HybridTlsProvider());
        context.init(keyManagers, trustManagers, null);
        return context;
    }

    static void ensureLibraries() {
        synchronized (HybridTls.class) {
            Provider crypto = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
            if (crypto == null) {
                crypto = new BouncyCastleProvider();
                Security.addProvider(crypto);
            }
            // The JSSE provider must use this crypto provider. A JSSE provider that searches the
            // platform list leaves X25519MLKEM768 disabled.
            if (Security.getProvider(BouncyCastleJsseProvider.PROVIDER_NAME) == null) {
                Security.addProvider(new BouncyCastleJsseProvider(crypto));
            }
        }
    }

    static SSLEngine pin(SSLEngine engine) {
        if (engine instanceof HybridTlsEngine) {
            return engine;
        }
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setProtocols(protocols());
        parameters.setNamedGroups(namedGroups());
        engine.setSSLParameters(parameters);
        if (engine instanceof BCSSLEngine bcEngine) {
            BCSSLParameters bcParameters = bcEngine.getParameters();
            bcParameters.setProtocols(protocols());
            bcParameters.setNamedGroups(namedGroups());
            bcParameters.setUseNamedGroupsOrder(true);
            bcEngine.setParameters(bcParameters);
        }
        engine.setEnabledProtocols(protocols());
        return engine;
    }

    static void pin(SSLSocket socket) {
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setProtocols(protocols());
        parameters.setNamedGroups(namedGroups());
        socket.setSSLParameters(parameters);
        if (socket instanceof BCSSLSocket bcSocket) {
            BCSSLParameters bcParameters = bcSocket.getParameters();
            bcParameters.setProtocols(protocols());
            bcParameters.setNamedGroups(namedGroups());
            bcParameters.setUseNamedGroupsOrder(true);
            bcSocket.setParameters(bcParameters);
        }
        socket.setEnabledProtocols(protocols());
    }

    static Provider libraryProvider() {
        Provider provider = Security.getProvider(BouncyCastleJsseProvider.PROVIDER_NAME);
        if (provider == null) {
            throw new IllegalStateException("JSSE provider " + BouncyCastleJsseProvider.PROVIDER_NAME + " is not installed");
        }
        return provider;
    }
}
