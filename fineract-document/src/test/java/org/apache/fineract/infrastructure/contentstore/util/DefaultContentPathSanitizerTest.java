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
package org.apache.fineract.infrastructure.contentstore.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.apache.fineract.infrastructure.contentstore.exception.ContentPathSanitizerException;
import org.junit.jupiter.api.Test;

class DefaultContentPathSanitizerTest {

    private final DefaultContentPathSanitizer sanitizer = new DefaultContentPathSanitizer();

    @Test
    void sanitizeShouldNormalizeRelativePath() {
        assertEquals("documents/clients/test.jpg", sanitizer.sanitize("documents/clients/1/../test.jpg"));
    }

    @Test
    void sanitizeShouldRejectParentTraversal() {
        assertThrows(ContentPathSanitizerException.class, () -> sanitizer.sanitize("../test.jpg"));
    }

    @Test
    void sanitizeShouldRejectAbsolutePath() {
        assertThrows(ContentPathSanitizerException.class, () -> sanitizer.sanitize("/tmp/test.jpg"));
    }
}
