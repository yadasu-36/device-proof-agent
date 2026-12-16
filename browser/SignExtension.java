import java.io.ByteArrayOutputStream;
import java.io.Console;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Base64;

/** Sign the exact extension ZIP with the deployment's dedicated JCEKS identity. */
public final class SignExtension {
    private static char[] password() throws Exception {
        Console console = System.console();
        if (console != null) return console.readPassword("Extension keystore password: ");
        Reader input = new InputStreamReader(System.in, StandardCharsets.UTF_8);
        char[] buffer = new char[1024];
        try {
            int count = 0;
            for (int ch; (ch = input.read()) >= 0 && ch != '\n' && ch != '\r'; ) {
                if (count == buffer.length) throw new IllegalArgumentException("Passphrase too long");
                buffer[count++] = (char) ch;
            }
            if (count == 0) throw new IllegalArgumentException("Missing extension passphrase");
            return Arrays.copyOf(buffer, count);
        } finally {
            Arrays.fill(buffer, '\0');
        }
    }

    private static byte[] littleEndian(int value) {
        return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array();
    }

    // CRX3 uses just three length-delimited protobuf messages. Field numbers
    // follow Chromium's components/crx_file/crx3.proto.
    private static void varint(ByteArrayOutputStream out, int value) {
        while (value >= 128) {
            out.write((value & 127) | 128);
            value >>>= 7;
        }
        out.write(value);
    }

    private static void field(ByteArrayOutputStream out, int number, byte[] bytes) {
        varint(out, (number << 3) | 2);
        varint(out, bytes.length);
        out.write(bytes, 0, bytes.length);
    }

    public static void main(String[] args) throws Exception {
        Path bundle = Paths.get(args[1]);
        KeyStore store = KeyStore.getInstance("JCEKS");
        PrivateKey key;
        PublicKey publicKey;
        char[] secret = password();
        try (InputStream in = Files.newInputStream(Paths.get(args[0]))) {
            store.load(in, secret);
            publicKey = store.getCertificate("extension").getPublicKey();
            if (!(publicKey instanceof RSAPublicKey) || ((RSAPublicKey) publicKey).getModulus().bitLength() < 2048
                    || !Arrays.equals(publicKey.getEncoded(), Base64.getDecoder().decode(args[2]))) {
                throw new IllegalArgumentException("Extension certificate does not match the deployment");
            }
            key = (PrivateKey) store.getKey("extension", secret);
        } finally {
            Arrays.fill(secret, '\0');
        }

        byte[] archive = Files.readAllBytes(bundle.resolve("extension.zip"));
        byte[] spki = publicKey.getEncoded();
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(spki);
        ByteArrayOutputStream signedData = new ByteArrayOutputStream();
        field(signedData, 1, Arrays.copyOf(digest, 16));
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        message.write("CRX3 SignedData\0".getBytes(StandardCharsets.US_ASCII));
        message.write(littleEndian(signedData.size()));
        signedData.writeTo(message);
        message.write(archive);

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(key);
        signer.update(message.toByteArray());
        byte[] signature = signer.sign();
        signer.initVerify(publicKey);
        signer.update(message.toByteArray());
        if (!signer.verify(signature)) throw new IllegalStateException("Extension signature check failed");

        ByteArrayOutputStream proof = new ByteArrayOutputStream();
        field(proof, 1, spki);
        field(proof, 2, signature);
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        field(header, 2, proof.toByteArray());
        field(header, 10000, signedData.toByteArray());
        ByteArrayOutputStream crx = new ByteArrayOutputStream();
        crx.write("Cr24".getBytes(StandardCharsets.US_ASCII));
        crx.write(littleEndian(3));
        crx.write(littleEndian(header.size()));
        header.writeTo(crx);
        crx.write(archive);
        Files.write(bundle.resolve("extension.crx"), crx.toByteArray(), StandardOpenOption.CREATE_NEW);
    }
}
