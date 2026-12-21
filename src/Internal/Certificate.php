<?php

namespace RobRichards\XMLSecLibs\Internal;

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
 * An X.509 certificate read with the installed phpseclib release line.
 *
 * phpseclib 3 loads a certificate into an X509 object and returns its
 * content as an array. phpseclib 4 returns an X509 object that maps the
 * content when it is read.
 * Not part of the supported extension surface.
 *
 * @internal
 */
final class Certificate
{
    /**
     * Name attribute types as phpseclib 3 prints them, by OID. phpseclib 4
     * names more types; any other type is printed as its OID with both.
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
     * @var \phpseclib3\File\X509|\phpseclib4\File\X509|null
     */
    private $x509;

    /**
     * The certificate content, with phpseclib 3.
     *
     * @var array|null
     */
    private $data;

    /**
     * The DER encoding the certificate was read from, with phpseclib 4.
     *
     * @var string|null
     */
    private $der;

    /**
     * @param \phpseclib3\File\X509|null $x509
     * @param array|null $data
     * @param string|null $der
     */
    private function __construct($x509, $data, $der)
    {
        $this->x509 = $x509;
        $this->data = $data;
        $this->der = $der;
    }

    /**
     * @param mixed $cert PEM, DER or bare base64
     * @return self|null null when $cert is not a certificate
     */
    public static function load(#[\SensitiveParameter] $cert): ?self
    {
        if (! Phpseclib::isVersion4()) {
            $x509 = new \phpseclib3\File\X509();
            $data = $x509->loadX509($cert);
            return is_array($data) ? new self($x509, $data, null) : null;
        }

        if (! is_string($cert)) {
            return null;
        }
        /* The structure is read in full here, as phpseclib 3 does on load.
         * An application can make phpseclib 4 accept malformed members; that
         * is turned off for the duration. */
        $lenient = \phpseclib4\File\ASN1::isBlobsOnBadDecodesEnabled();
        \phpseclib4\File\ASN1::disableBlobsOnBadDecodes();
        try {
            $certificate = \phpseclib4\File\ASN1::mapConstructed(
                \phpseclib4\File\ASN1::decodeBER(\phpseclib4\File\ASN1::extractBER($cert)),
                \phpseclib4\File\ASN1\Maps\Certificate::MAP
            );
            $certificate->toArray();
            return new self(null, null, $certificate->getEncoded());
        } catch (\Exception $e) {
            return null;
        } finally {
            if ($lenient) {
                \phpseclib4\File\ASN1::enableBlobsOnBadDecodes();
            }
        }
    }

    /**
     * The certificate in PEM format.
     *
     * phpseclib 3 encodes the content it read. With phpseclib 4 this is the
     * encoding the certificate was read from: X509::toString() loads the
     * public key and writes it again, which is not the same bytes for every
     * key type.
     *
     * @return string|false
     */
    public function toPem()
    {
        if ($this->der === null) {
            return $this->x509->saveX509($this->data);
        }

        return "-----BEGIN CERTIFICATE-----\r\n" . chunk_split(base64_encode($this->der), 64) . '-----END CERTIFICATE-----';
    }

    /**
     * The serial number in decimal.
     */
    public function getSerialNumber(): ?string
    {
        if ($this->der === null) {
            if (! isset($this->data['tbsCertificate']['serialNumber'])) {
                return null;
            }
            $serial = $this->data['tbsCertificate']['serialNumber'];
        } else {
            $serial = $this->x509()['tbsCertificate']['serialNumber'];
        }
        if (is_object($serial) && method_exists($serial, 'toString')) {
            return $serial->toString();
        }
        return (string) $serial;
    }

    private function x509(): \phpseclib4\File\X509
    {
        if ($this->x509 === null) {
            $this->x509 = \phpseclib4\File\X509::load($this->der, \phpseclib4\File\ASN1::FORMAT_DER);
        }
        return $this->x509;
    }

    /**
     * The attributes of the subject or issuer name in encoded order, each as
     * the name phpseclib 3 prints for its type and its value.
     *
     * Every attribute is included, also the second and later attributes of a
     * multi-valued RDN (for example CN=Alice+OU=Eng), which getDN() with
     * DN_OPENSSL leaves out.
     *
     * @param bool $issuer
     * @return array<int, array{0: int|string, 1: mixed}>|null
     */
    public function getNameAttributes($issuer): ?array
    {
        return $this->der === null ? $this->getNameAttributes3($issuer) : $this->getNameAttributes4($issuer);
    }

    /**
     * @param bool $issuer
     * @return array<int, array{0: int|string, 1: mixed}>|null
     */
    private function getNameAttributes3($issuer): ?array
    {
        $dn = $issuer
            ? $this->x509->getIssuerDN(\phpseclib3\File\X509::DN_ARRAY)
            : $this->x509->getDN(\phpseclib3\File\X509::DN_ARRAY);
        if (! is_array($dn) || empty($dn['rdnSequence']) || ! is_array($dn['rdnSequence'])) {
            return null;
        }

        $attributes = array();
        foreach ($dn['rdnSequence'] as $rdn) {
            foreach ($rdn as $attribute) {
                $single = $this->x509->getDN(
                    \phpseclib3\File\X509::DN_OPENSSL,
                    array('rdnSequence' => array(array($attribute)))
                );
                if (! is_array($single)) {
                    continue;
                }
                foreach ($single as $name => $value) {
                    if ($value === '' && isset($attribute['value']) && is_array($attribute['value'])) {
                        $raw = reset($attribute['value']);
                        if (is_string($raw)) {
                            $value = $raw;
                        }
                    }
                    $attributes[] = array($name, $value);
                }
            }
        }
        return $attributes;
    }

    /**
     * @param bool $issuer
     * @return array<int, array{0: int|string, 1: mixed}>|null
     */
    private function getNameAttributes4($issuer): ?array
    {
        $attributes = array();
        foreach ($this->x509()['tbsCertificate'][$issuer ? 'issuer' : 'subject']['rdnSequence'] as $rdn) {
            foreach ($rdn as $attribute) {
                $type = $attribute['type'];
                /* Reading an OID as a string decodes it; its value is then the dotted form. */
                $oid = (string) $type;
                if ($type instanceof \phpseclib4\File\ASN1\Types\OID && is_string($type->value)) {
                    $oid = $type->value;
                }
                $x509 = new \phpseclib4\File\X509();
                $x509->setSubjectDN(array('rdnSequence' => array(array($attribute))));
                foreach ($x509->getSubjectDN(\phpseclib4\File\X509::DN_OPENSSL) as $value) {
                    $attributes[] = array(self::ATTRIBUTE_NAMES[$oid] ?? $oid, (string) $value);
                }
            }
        }
        return $attributes === array() ? null : $attributes;
    }
}
