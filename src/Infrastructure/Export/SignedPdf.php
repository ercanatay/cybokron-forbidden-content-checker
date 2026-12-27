<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Export;

use ForbiddenChecker\Infrastructure\Security\ReportSigner;

/**
 * One page of text with an attached file and a standard PDF signature (adbe.pkcs7.detached) over the
 * whole document. PDF readers that know signatures can check it, and so can verify().
 */
final class SignedPdf
{
    /** Room for the signature, whose size is only known after the document is complete. */
    private const SIGNATURE_BYTES = 4096;
    private const RANGE_WIDTH = 40;

    /**
     * @param array<int, string> $lines ASCII
     * @param string $name ASCII file name of the attachment
     */
    public static function create(array $lines, string $name, string $attachment, ReportSigner $signer, int $time): string
    {
        $text = "BT\n/F1 12 Tf\n50 780 Td\n";
        foreach ($lines as $i => $line) {
            $text .= ($i > 0 ? "0 -18 Td\n" : '') . self::string($line) . " Tj\n";
        }
        $text .= 'ET';
        $compressed = (string) gzcompress($attachment);
        $fileName = self::string($name);

        $objects = [
            '<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [8 0 R] /SigFlags 3 >> /Names << /EmbeddedFiles << /Names [' . $fileName . ' 6 0 R] >> >> >>',
            '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Annots [8 0 R] /Resources << /Font << /F1 5 0 R >> >> >>',
            '<< /Length ' . strlen($text) . " >> stream\n" . $text . "\nendstream",
            '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
            '<< /Type /Filespec /F ' . $fileName . ' /UF ' . $fileName . ' /EF << /F 7 0 R >> >>',
            '<< /Type /EmbeddedFile /Subtype /application#2Fjson /Filter /FlateDecode /Params << /Size ' . strlen($attachment) . ' >> /Length ' . strlen($compressed) . " >> stream\n" . $compressed . "\nendstream",
            '<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature) /V 9 0 R /P 3 0 R /Rect [0 0 0 0] /F 132 >>',
            '<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /M (D:' . gmdate('YmdHis', $time) . 'Z)'
                . ' /ByteRange [' . str_repeat(' ', self::RANGE_WIDTH) . '] /Contents <' . str_repeat('0', 2 * self::SIGNATURE_BYTES) . '> >>',
        ];

        $pdf = "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n";
        $offsets = [];
        foreach ($objects as $i => $object) {
            $offsets[] = strlen($pdf);
            $pdf .= ($i + 1) . ' 0 obj ' . $object . " endobj\n";
        }

        // Everything but the value of /Contents is signed, including its own position.
        $start = strpos($pdf, '/Contents <', (int) end($offsets)) + strlen('/Contents ');
        $end = $start + 2 * self::SIGNATURE_BYTES + 2;

        $xrefOffset = strlen($pdf);
        $size = count($objects) + 1;
        $pdf .= "xref\n0 " . $size . "\n0000000000 65535 f \n";
        foreach ($offsets as $offset) {
            $pdf .= sprintf("%010d 00000 n \n", $offset);
        }
        $pdf .= 'trailer << /Size ' . $size . " /Root 1 0 R >>\nstartxref\n" . $xrefOffset . "\n%%EOF";

        $range = str_pad('0 ' . $start . ' ' . $end . ' ' . (strlen($pdf) - $end), self::RANGE_WIDTH);
        $pdf = substr_replace($pdf, $range, (int) strpos($pdf, '/ByteRange [', (int) end($offsets)) + strlen('/ByteRange ['), self::RANGE_WIDTH);

        $signature = bin2hex($signer->sign(substr($pdf, 0, $start) . substr($pdf, $end)));
        if (strlen($signature) > 2 * self::SIGNATURE_BYTES || strlen($range) !== self::RANGE_WIDTH) {
            throw new \RuntimeException('The signature does not fit into the report.');
        }

        return substr_replace($pdf, $signature, $start + 1, strlen($signature));
    }

    /**
     * Checks a report made by create().
     *
     * @param string $trusted Certificate or public key (PEM) of the installation
     * @return string|null The attached file; null when the report was changed or signed by somebody else
     */
    public static function verify(string $pdf, string $trusted): ?string
    {
        // Exactly one signature, over every byte but its own value: nothing can be added behind it.
        if (preg_match_all('~/ByteRange \[(\d+) (\d+) (\d+) (\d+) *\] /Contents <~', $pdf, $ranges, PREG_SET_ORDER) !== 1) {
            return null;
        }
        [, $first, $start, $end, $rest] = array_map('intval', $ranges[0]);
        $value = $end > $start ? substr($pdf, $start, $end - $start) : '';
        if ($first !== 0 || $end + $rest !== strlen($pdf) || preg_match('/^<(?:[0-9a-f]{2})+>$/D', $value) !== 1) {
            return null;
        }

        $content = substr($pdf, 0, $start) . substr($pdf, $end);
        if (!ReportSigner::verify($content, (string) hex2bin(substr($value, 1, -1)), $trusted)) {
            return null;
        }

        if (preg_match('~/Type /EmbeddedFile [^\n]*/Length (\d+) >> stream\n~', $content, $match, PREG_OFFSET_CAPTURE) !== 1) {
            return null;
        }
        $attachment = @gzuncompress(substr($content, $match[0][1] + strlen($match[0][0]), (int) $match[1][0]));

        return $attachment === false ? null : $attachment;
    }

    private static function string(string $text): string
    {
        return '(' . str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $text) . ')';
    }
}
