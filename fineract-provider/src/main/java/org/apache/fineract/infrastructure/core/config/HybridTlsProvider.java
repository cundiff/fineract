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

import java.security.Provider;

/**
 * JSSE provider installed only while the server connector is created. It delegates the handshake to the library
 * provider and pins the named groups on every engine.
 */
public final class HybridTlsProvider extends Provider {

    private static final long serialVersionUID = 1L;

    public HybridTlsProvider() {
        super(HybridTls.PROVIDER_NAME, "1.0", "TLS 1.3 named groups for the server connector");
        putService(new Service(this, "SSLContext", "TLS", HybridTlsContextSpi.class.getName(), null, null));
        putService(new Service(this, "SSLContext", "TLSv1.3", HybridTlsContextSpi.class.getName(), null, null));
    }
}
