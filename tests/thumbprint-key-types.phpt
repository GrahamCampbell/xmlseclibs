--TEST--
loadKey() keeps a certificate as it was read, for every public key type
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityKey;

function der($pem) {
    return base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $pem));
}

/* An RSA, an ECDSA and an X25519 certificate. */
foreach (array('mycert.pem', 'ec-p256-cert.pem', 'x25519-cert.pem') as $file) {
    $pem = file_get_contents(dirname(__FILE__) . '/' . $file);
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
    $key->loadKey($pem, false, true);
    echo $file . ': certificate ' . (der($key->getX509Certificate()) === der($pem) ? 'same' : 'changed')
        . ', thumbprint ' . ($key->getX509Thumbprint() === sha1(der($pem)) ? 'same' : 'changed') . "\n";
}
?>
--EXPECT--
mycert.pem: certificate same, thumbprint same
ec-p256-cert.pem: certificate same, thumbprint same
x25519-cert.pem: certificate same, thumbprint same
