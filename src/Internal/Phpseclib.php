<?php

namespace RobRichards\XMLSecLibs\Internal;

use RuntimeException;

/**
 * xmlseclibs.php
 *
 * Copyright (c) 2007-2026, Robert Richards <rrichards@cdatazone.org>.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *
 *   * Neither the name of Robert Richards nor the names of his
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * @author    Robert Richards <rrichards@cdatazone.org>
 * @copyright 2007-2026 Robert Richards <rrichards@cdatazone.org>
 * @license   http://www.opensource.org/licenses/bsd-license.php  BSD License
 */

/**
 * Binds the library to the installed phpseclib release line.
 *
 * phpseclib 3 and phpseclib 4 are rooted at the phpseclib3 and phpseclib4
 * namespaces. boot() publishes the classes whose API is the same in both
 * under RobRichards\XMLSecLibs\Internal\Phpseclib\, so the rest of the
 * library refers to one set of names. Certificate handling and ASN.1 mapping
 * differ between the two and are implemented for each, here and in
 * Certificate.
 *
 * When both namespaces can be loaded, phpseclib 4 is used.
 * Not part of the supported extension surface.
 *
 * @internal
 */
final class Phpseclib
{
    /**
     * The phpseclib classes the library uses, relative to the root namespace.
     */
    private const CLASSES = array(
        'Crypt\\AES',
        'Crypt\\Common\\AsymmetricKey',
        'Crypt\\DSA',
        'Crypt\\EC',
        'Crypt\\EC\\Formats\\Keys\\PKCS8',
        'Crypt\\EC\\PrivateKey',
        'Crypt\\EC\\PublicKey',
        'Crypt\\PublicKeyLoader',
        'Crypt\\RSA',
        'Crypt\\RSA\\Formats\\Keys\\PKCS8',
        'Crypt\\RSA\\PrivateKey',
        'Crypt\\RSA\\PublicKey',
        'Crypt\\TripleDES',
        'Exception\\NoKeyLoadedException',
    );

    /**
     * @var string|null
     */
    private static $namespace = null;

    /**
     * Publish the phpseclib classes under this namespace. A second call does nothing.
     *
     * Every class is published here, before any of them is used: instanceof
     * and parameter types do not autoload, so a name published on demand
     * would not match an object created earlier.
     *
     * @throws RuntimeException when neither phpseclib 3 nor phpseclib 4 can be loaded
     */
    public static function boot(): void
    {
        if (self::$namespace !== null) {
            return;
        }
        if (class_exists('phpseclib4\\Crypt\\RSA')) {
            $namespace = 'phpseclib4';
        } elseif (class_exists('phpseclib3\\Crypt\\RSA')) {
            $namespace = 'phpseclib3';
        } else {
            throw new RuntimeException('xmlseclibs: phpseclib 3 or phpseclib 4 is required');
        }
        foreach (self::CLASSES as $class) {
            $alias = __CLASS__ . '\\' . $class;
            if (! class_exists($alias, false)) {
                class_alias($namespace . '\\' . $class, $alias);
            }
        }
        self::$namespace = $namespace;
    }

    /**
     * The root namespace of the phpseclib in use: "phpseclib3" or "phpseclib4".
     */
    public static function getNamespace(): string
    {
        self::boot();
        return self::$namespace;
    }

    public static function isVersion4(): bool
    {
        return self::getNamespace() === 'phpseclib4';
    }

    /**
     * True when $key is an ASN.1 SubjectPublicKeyInfo or OneAsymmetricKey
     * (PKCS#8) structure, whatever its algorithm.
     *
     * @param string $key PEM, DER or bare base64
     * @throws \Throwable when the input cannot be decoded
     */
    public static function isAsn1KeyContainer(#[\SensitiveParameter] $key): bool
    {
        return self::isVersion4() ? self::isAsn1KeyContainer4($key) : self::isAsn1KeyContainer3($key);
    }

    private static function isAsn1KeyContainer3(#[\SensitiveParameter] $key): bool
    {
        $ber = \phpseclib3\File\ASN1::extractBER($key);
        if ($ber === false) {
            $ber = $key;
        }
        $decoded = \phpseclib3\File\ASN1::decodeBER($ber);
        if (! $decoded) {
            return false;
        }

        if (is_array(\phpseclib3\File\ASN1::asn1map($decoded[0], \phpseclib3\File\ASN1\Maps\SubjectPublicKeyInfo::MAP))) {
            return true;
        }
        if (is_array(\phpseclib3\File\ASN1::asn1map($decoded[0], \phpseclib3\File\ASN1\Maps\OneAsymmetricKey::MAP))) {
            return true;
        }

        return false;
    }

    /**
     * phpseclib 4 maps a structure when its members are read, so each
     * candidate is read in full. An application can make phpseclib 4 accept
     * malformed members; that is turned off for the duration.
     */
    private static function isAsn1KeyContainer4(#[\SensitiveParameter] $key): bool
    {
        $lenient = \phpseclib4\File\ASN1::isBlobsOnBadDecodesEnabled();
        \phpseclib4\File\ASN1::disableBlobsOnBadDecodes();
        try {
            $decoded = \phpseclib4\File\ASN1::decodeBER(\phpseclib4\File\ASN1::extractBER($key));
            foreach (array(
                \phpseclib4\File\ASN1\Maps\SubjectPublicKeyInfo::MAP,
                \phpseclib4\File\ASN1\Maps\OneAsymmetricKey::MAP,
            ) as $map) {
                try {
                    \phpseclib4\File\ASN1::mapConstructed($decoded, $map)->toArray();
                    return true;
                } catch (\Exception $e) {
                }
            }
        } finally {
            if ($lenient) {
                \phpseclib4\File\ASN1::enableBlobsOnBadDecodes();
            }
        }

        return false;
    }
}
