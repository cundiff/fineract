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

import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Locale;
import java.util.Set;

/**
 * Accepts an ML-DSA listener leaf, or the stopgap leaves this JDK can present: P-384 with SHA-384, or RSA-3072 (or
 * stronger) with SHA-384 or SHA-512.
 */
public final class ListenerCertificatePolicy {

    private static final Set<String> ML_DSA_SIGNATURE_OIDS = Set.of("2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18",
            "2.16.840.1.101.3.4.3.19");

    private static final String SHA384_WITH_ECDSA = "SHA384withECDSA";
    private static final String ECDSA_WITH_SHA384_OID = "1.2.840.10045.4.3.3";
    private static final int P384_FIELD_BITS = 384;
    private static final int MINIMUM_RSA_BITS = 3072;

    private ListenerCertificatePolicy() {}

    public static boolean acceptable(final X509Certificate certificate) {
        return isMlDsa(certificate) || isP384WithSha384(certificate) || isRsaStopgap(certificate);
    }

    public static void requireAcceptable(final X509Certificate certificate) {
        if (!acceptable(certificate)) {
            throw new IllegalStateException(
                    "Listener leaf must be ML-DSA, P-384 with SHA-384, or RSA-3072 or stronger with SHA-384 or SHA-512.");
        }
    }

    private static boolean isMlDsa(final X509Certificate certificate) {
        return namesMlDsa(certificate.getSigAlgName()) || namesMlDsa(certificate.getSigAlgOID())
                || namesMlDsa(certificate.getPublicKey().getAlgorithm()) || ML_DSA_SIGNATURE_OIDS.contains(certificate.getSigAlgOID());
    }

    private static boolean namesMlDsa(final String value) {
        return value != null && value.toUpperCase(Locale.ROOT).replace("-", "").contains("MLDSA");
    }

    private static boolean isP384WithSha384(final X509Certificate certificate) {
        if (!(certificate.getPublicKey() instanceof ECPublicKey ecPublicKey)) {
            return false;
        }
        int fieldBits = ecPublicKey.getParams().getCurve().getField().getFieldSize();
        boolean sha384 = SHA384_WITH_ECDSA.equalsIgnoreCase(certificate.getSigAlgName())
                || ECDSA_WITH_SHA384_OID.equals(certificate.getSigAlgOID());
        return fieldBits == P384_FIELD_BITS && sha384;
    }

    private static boolean isRsaStopgap(final X509Certificate certificate) {
        if (!(certificate.getPublicKey() instanceof RSAPublicKey rsaPublicKey)) {
            return false;
        }
        if (rsaPublicKey.getModulus().bitLength() < MINIMUM_RSA_BITS) {
            return false;
        }
        String name = certificate.getSigAlgName() == null ? "" : certificate.getSigAlgName().toUpperCase(Locale.ROOT);
        String oid = certificate.getSigAlgOID();
        return name.contains("SHA384") || name.contains("SHA512") || "1.2.840.113549.1.1.12".equals(oid)
                || "1.2.840.113549.1.1.13".equals(oid);
    }
}
