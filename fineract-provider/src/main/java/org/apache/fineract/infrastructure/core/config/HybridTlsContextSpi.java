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

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyManagementException;
import java.security.SecureRandom;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;

/**
 * Delegates the TLS context to the library JSSE provider and pins named groups on each engine.
 */
public final class HybridTlsContextSpi extends SSLContextSpi {

    private final SSLContext delegate;

    public HybridTlsContextSpi() {
        HybridTls.ensureLibraries();
        try {
            this.delegate = SSLContext.getInstance("TLS", BouncyCastleJsseProvider.PROVIDER_NAME);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("TLS context is not available from " + BouncyCastleJsseProvider.PROVIDER_NAME, e);
        }
    }

    @Override
    protected void engineInit(KeyManager[] keyManagers, TrustManager[] trustManagers, SecureRandom random) throws KeyManagementException {
        delegate.init(keyManagers, trustManagers, random);
    }

    @Override
    protected SSLSocketFactory engineGetSocketFactory() {
        return new PinnedSocketFactory(delegate.getSocketFactory());
    }

    @Override
    protected SSLServerSocketFactory engineGetServerSocketFactory() {
        return new PinnedServerSocketFactory(delegate.getServerSocketFactory());
    }

    @Override
    protected SSLEngine engineCreateSSLEngine() {
        return new HybridTlsEngine(delegate.createSSLEngine());
    }

    @Override
    protected SSLEngine engineCreateSSLEngine(String host, int port) {
        return new HybridTlsEngine(delegate.createSSLEngine(host, port));
    }

    @Override
    protected SSLSessionContext engineGetServerSessionContext() {
        return delegate.getServerSessionContext();
    }

    @Override
    protected SSLSessionContext engineGetClientSessionContext() {
        return delegate.getClientSessionContext();
    }

    @Override
    protected SSLParameters engineGetDefaultSSLParameters() {
        return pinned(delegate.getDefaultSSLParameters());
    }

    @Override
    protected SSLParameters engineGetSupportedSSLParameters() {
        SSLParameters parameters = delegate.getSupportedSSLParameters();
        parameters.setProtocols(HybridTls.protocols());
        return parameters;
    }

    private static SSLParameters pinned(SSLParameters parameters) {
        parameters.setProtocols(HybridTls.protocols());
        parameters.setNamedGroups(HybridTls.namedGroups());
        return parameters;
    }

    private static final class PinnedSocketFactory extends SSLSocketFactory {

        private final SSLSocketFactory delegate;

        private PinnedSocketFactory(SSLSocketFactory delegate) {
            this.delegate = delegate;
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return delegate.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return delegate.getSupportedCipherSuites();
        }

        @Override
        public Socket createSocket(Socket socket, String host, int port, boolean autoClose) throws IOException {
            return pin(delegate.createSocket(socket, host, port, autoClose));
        }

        @Override
        public Socket createSocket(String host, int port) throws IOException {
            return pin(delegate.createSocket(host, port));
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress local, int localPort) throws IOException {
            return pin(delegate.createSocket(host, port, local, localPort));
        }

        @Override
        public Socket createSocket(InetAddress host, int port) throws IOException {
            return pin(delegate.createSocket(host, port));
        }

        @Override
        public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort) throws IOException {
            return pin(delegate.createSocket(host, port, local, localPort));
        }

        private static Socket pin(Socket socket) {
            if (socket instanceof SSLSocket sslSocket) {
                HybridTls.pin(sslSocket);
            }
            return socket;
        }
    }

    private static final class PinnedServerSocketFactory extends SSLServerSocketFactory {

        private final SSLServerSocketFactory delegate;

        private PinnedServerSocketFactory(SSLServerSocketFactory delegate) {
            this.delegate = delegate;
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return delegate.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return delegate.getSupportedCipherSuites();
        }

        @Override
        public SSLServerSocket createServerSocket(int port) throws IOException {
            return pin((SSLServerSocket) delegate.createServerSocket(port));
        }

        @Override
        public SSLServerSocket createServerSocket(int port, int backlog) throws IOException {
            return pin((SSLServerSocket) delegate.createServerSocket(port, backlog));
        }

        @Override
        public SSLServerSocket createServerSocket(int port, int backlog, InetAddress address) throws IOException {
            return pin((SSLServerSocket) delegate.createServerSocket(port, backlog, address));
        }

        private static SSLServerSocket pin(SSLServerSocket socket) {
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setProtocols(HybridTls.protocols());
            parameters.setNamedGroups(HybridTls.namedGroups());
            socket.setSSLParameters(parameters);
            socket.setEnabledProtocols(HybridTls.protocols());
            return socket;
        }
    }
}
