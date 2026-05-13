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

import static java.util.Objects.requireNonNull;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.lang3.StringUtils;
import org.apache.fineract.infrastructure.contentstore.exception.ContentPathSanitizerException;
import org.springframework.stereotype.Component;

@Slf4j
@Component
public class DefaultContentPathSanitizer implements ContentPathSanitizer {

    @Override
    public String sanitize(String path) {
        requireNonNull(path, "Path missing");

        final Path sanitizedPath;
        try {
            sanitizedPath = Path.of(path).normalize();
        } catch (InvalidPathException e) {
            throw new ContentPathSanitizerException("Invalid content path");
        }

        if (sanitizedPath.isAbsolute() || startsWithParentDirectory(sanitizedPath) || StringUtils.isBlank(sanitizedPath.toString())) {
            throw new ContentPathSanitizerException("Content path must stay within the configured content root");
        }

        if (log.isDebugEnabled()) {
            final var fileName = FilenameUtils.getName(sanitizedPath.toString()).toLowerCase();

            log.debug("Path: {} -> {} ({})", path, sanitizedPath, fileName);
        }

        return sanitizedPath.toString();
    }

    private boolean startsWithParentDirectory(Path path) {
        return path.getNameCount() > 0 && "..".equals(path.getName(0).toString());
    }
}
