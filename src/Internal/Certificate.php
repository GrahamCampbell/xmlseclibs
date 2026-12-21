<?php

namespace RobRichards\XMLSecLibs\Internal;

use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Maps;
use phpseclib4\File\ASN1\Types\OID;
use phpseclib4\File\X509;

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
 * An X.509 certificate read with phpseclib.
 *
 * Not part of the supported extension surface.
 *
 * @internal
 */
final class Certificate
{
    /**
     * Name attribute types as earlier versions printed them, by OID. Any
     * other type is printed as its OID.
     */
    private const ATTRIBUTE_NAMES = array(
        '1.2.840.113549.1.9.1' => 'emailAddress',
        '1.2.840.113549.1.9.2' => 'unstructuredName',
        '1.2.840.113549.1.9.7' => 'challengePassword',
        '1.2.840.113549.1.9.14' => 'extensionRequest',
        '1.3.6.1.4.1.311.60.2.1.1' => 'jurisdictionLocalityName',
        '1.3.6.1.4.1.311.60.2.1.2' => 'jurisdictionOfIncorporationStateOrProvinceName',
        '1.3.6.1.4.1.311.60.2.1.3' => 'jurisdictionOfIncorporationCountryName',
        '2.5.4.3' => 'CN',
        '2.5.4.4' => 'SN',
        '2.5.4.5' => 'serialNumber',
        '2.5.4.6' => 'C',
        '2.5.4.7' => 'L',
        '2.5.4.8' => 'ST',
        '2.5.4.9' => 'streetAddress',
        '2.5.4.10' => 'O',
        '2.5.4.11' => 'OU',
        '2.5.4.12' => 'title',
        '2.5.4.13' => 'description',
        '2.5.4.15' => 'businessCategory',
        '2.5.4.16' => 'postalAddress',
        '2.5.4.17' => 'postalCode',
        '2.5.4.41' => 'name',
        '2.5.4.42' => 'givenName',
        '2.5.4.43' => 'initials',
        '2.5.4.44' => 'generationQualifier',
        '2.5.4.45' => 'x500UniqueIdentifier',
        '2.5.4.46' => 'dnQualifier',
        '2.5.4.65' => 'pseudonym',
        '2.5.4.72' => 'role',
        '2.5.4.97' => 'organizationIdentifier',
    );

    /**
     * The DER encoding the certificate was read from.
     *
     * @var string
     */
    private $der;

    /**
     * @var X509|null
     */
    private $x509 = null;

    private function __construct(string $der)
    {
        $this->der = $der;
    }

    /**
     * @param mixed $cert PEM, DER or bare base64
     * @return self|null null when $cert is not a certificate
     */
    public static function load(#[\SensitiveParameter] $cert): ?self
    {
        if (! is_string($cert)) {
            return null;
        }
        /* phpseclib maps a structure when its members are read, so it is read
         * in full here. An application can make phpseclib accept malformed
         * members; that is turned off for the duration. */
        $lenient = ASN1::isBlobsOnBadDecodesEnabled();
        ASN1::disableBlobsOnBadDecodes();
        try {
            $certificate = ASN1::mapConstructed(ASN1::decodeBER(ASN1::extractBER($cert)), Maps\Certificate::MAP);
            $certificate->toArray();
            return new self($certificate->getEncoded());
        } catch (\Exception $e) {
            return null;
        } finally {
            if ($lenient) {
                ASN1::enableBlobsOnBadDecodes();
            }
        }
    }

    /**
     * The certificate in PEM format, in the encoding it was read from.
     *
     * X509::toString() loads the public key and writes it again, which is
     * not the same bytes for every key type.
     */
    public function toPem(): string
    {
        return "-----BEGIN CERTIFICATE-----\r\n" . chunk_split(base64_encode($this->der), 64) . '-----END CERTIFICATE-----';
    }

    /**
     * The serial number in decimal.
     */
    public function getSerialNumber(): string
    {
        $serial = $this->x509()['tbsCertificate']['serialNumber'];
        if (is_object($serial) && method_exists($serial, 'toString')) {
            return $serial->toString();
        }
        return (string) $serial;
    }

    /**
     * The attributes of the subject or issuer name in encoded order, each as
     * the name of its type and its value.
     *
     * Every attribute is included, also the second and later attributes of a
     * multi-valued RDN (for example CN=Alice+OU=Eng), which getSubjectDN()
     * with DN_OPENSSL leaves out.
     *
     * @param bool $issuer
     * @return array<int, array{0: string, 1: string}>|null
     */
    public function getNameAttributes($issuer): ?array
    {
        $attributes = array();
        foreach ($this->x509()['tbsCertificate'][$issuer ? 'issuer' : 'subject']['rdnSequence'] as $rdn) {
            foreach ($rdn as $attribute) {
                $type = $attribute['type'];
                /* Reading an OID as a string decodes it; its value is then the dotted form. */
                $oid = (string) $type;
                if ($type instanceof OID && is_string($type->value)) {
                    $oid = $type->value;
                }
                $x509 = new X509();
                $x509->setSubjectDN(array('rdnSequence' => array(array($attribute))));
                foreach ($x509->getSubjectDN(X509::DN_OPENSSL) as $value) {
                    $attributes[] = array(self::ATTRIBUTE_NAMES[$oid] ?? $oid, (string) $value);
                }
            }
        }
        return $attributes === array() ? null : $attributes;
    }

    private function x509(): X509
    {
        if ($this->x509 === null) {
            $this->x509 = X509::load($this->der, ASN1::FORMAT_DER);
        }
        return $this->x509;
    }
}
