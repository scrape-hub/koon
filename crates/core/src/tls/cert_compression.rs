use btls::ssl::{CertificateCompressionAlgorithm, CertificateCompressor};

fn unsupported_compress(input: &[u8], output: &mut dyn std::io::Write) -> std::io::Result<()> {
    let _ = (input, output);
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "compression not implemented",
    ))
}

#[derive(Debug)]
pub struct BrotliCertCompressor;

impl CertificateCompressor for BrotliCertCompressor {
    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::BROTLI
    }

    fn compress(&self, input: &[u8], output: &mut dyn std::io::Write) -> std::io::Result<()> {
        unsupported_compress(input, output)
    }

    fn decompress(&self, input: &[u8], output: &mut dyn std::io::Write) -> std::io::Result<()> {
        let mut output = output;
        brotli_decompressor::BrotliDecompress(&mut std::io::Cursor::new(input), &mut output)
    }
}

#[derive(Debug)]
pub struct ZlibCertCompressor;

impl CertificateCompressor for ZlibCertCompressor {
    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::ZLIB
    }

    fn compress(&self, input: &[u8], output: &mut dyn std::io::Write) -> std::io::Result<()> {
        unsupported_compress(input, output)
    }

    fn decompress(&self, input: &[u8], output: &mut dyn std::io::Write) -> std::io::Result<()> {
        std::io::copy(&mut flate2::read::ZlibDecoder::new(input), output).map(|_| ())
    }
}

#[derive(Debug)]
pub struct ZstdCertCompressor;

impl CertificateCompressor for ZstdCertCompressor {
    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::ZSTD
    }

    fn compress(&self, input: &[u8], output: &mut dyn std::io::Write) -> std::io::Result<()> {
        unsupported_compress(input, output)
    }

    fn decompress(&self, input: &[u8], output: &mut dyn std::io::Write) -> std::io::Result<()> {
        std::io::copy(&mut zstd::Decoder::new(input)?, output).map(|_| ())
    }
}
