<?php

declare(strict_types=1);

/*
 * Generates public/assets/og.png (1200×630), the social/WhatsApp link preview
 * image referenced by the og:image and twitter:image meta tags.
 * Run: php bin/make-og.php  (requires the GD extension and a TTF font)
 */

$root = dirname(__DIR__);
$out = $root . '/public/assets/og.png';
$fontDir = 'C:/Windows/Fonts';
$bold = $fontDir . '/arialbd.ttf';
$regular = $fontDir . '/arial.ttf';
if (!is_file($bold)) {
    $bold = $regular;
}
if (!is_file($regular)) {
    fwrite(STDERR, "No TTF font found in $fontDir\n");
    exit(1);
}

$w = 1200;
$h = 630;
$img = imagecreatetruecolor($w, $h);
imageantialias($img, true);

$alloc = fn (int $r, int $g, int $b, int $a = 0) => imagecolorallocatealpha($img, $r, $g, $b, $a);
$bg = $alloc(11, 18, 32);          // #0b1220
$brand = $alloc(37, 99, 235);      // #2563eb
$brandSoft = $alloc(27, 42, 77);   // #1b2a4d
$accent = $alloc(45, 212, 191);    // #2dd4bf
$text = $alloc(230, 236, 247);     // #e6ecf7
$muted = $alloc(169, 182, 204);    // #a9b6cc
$white = $alloc(255, 255, 255);

imagefilledrectangle($img, 0, 0, $w, $h, $bg);
imagefilledrectangle($img, 0, $h - 10, $w, $h, $accent);
imagefilledrectangle($img, 0, $h - 10, (int) ($w * 0.55), $h, $brand);

// Soft rings top-right for depth.
for ($i = 9; $i >= 0; $i--) {
    imagefilledellipse($img, 1080, 110, 90 + $i * 36, 90 + $i * 36, $alloc(37, 99, 235, 112));
}
imagefilledellipse($img, 1080, 110, 90, 90, $brandSoft);

// Logo: rounded blue square.
$logoX = 70;
$logoS = 200;
$logoY = (int) ($h / 2 - $logoS / 2);
$r = 34;
imagefilledrectangle($img, $logoX + $r, $logoY, $logoX + $logoS - $r, $logoY + $logoS, $brand);
imagefilledrectangle($img, $logoX, $logoY + $r, $logoX + $logoS, $logoY + $logoS - $r, $brand);
foreach ([[$logoX + $r, $logoY + $r], [$logoX + $logoS - $r, $logoY + $r], [$logoX + $r, $logoY + $logoS - $r], [$logoX + $logoS - $r, $logoY + $logoS - $r]] as [$cx, $cy]) {
    imagefilledellipse($img, $cx, $cy, $r * 2, $r * 2, $brand);
}

// Shield outline scaled from the 64x64 favicon path into the logo box.
$s = $logoS / 64;
$shield = [
    [$logoX + 32 * $s, $logoY + 14 * $s],
    [$logoX + 46 * $s, $logoY + 20 * $s],
    [$logoX + 46 * $s, $logoY + 32 * $s],
    [$logoX + 43 * $s, $logoY + 41 * $s],
    [$logoX + 38 * $s, $logoY + 47 * $s],
    [$logoX + 32 * $s, $logoY + 51 * $s],
    [$logoX + 26 * $s, $logoY + 47 * $s],
    [$logoX + 21 * $s, $logoY + 41 * $s],
    [$logoX + 18 * $s, $logoY + 32 * $s],
    [$logoX + 18 * $s, $logoY + 20 * $s],
];
imagesetthickness($img, 9);
imagepolygon($img, array_merge(...$shield), $white);
// Check mark.
imagesetthickness($img, 11);
imageline($img, (int) ($logoX + 25 * $s), (int) ($logoY + 33 * $s), (int) ($logoX + 30 * $s), (int) ($logoY + 38 * $s), $accent);
imageline($img, (int) ($logoX + 30 * $s), (int) ($logoY + 38 * $s), (int) ($logoX + 41 * $s), (int) ($logoY + 24 * $s), $accent);

// Text block, sized to fit.
$tx = $logoX + $logoS + 56;
$maxW = $w - $tx - 60;
$fit = static function (string $str, string $font, int $size) use ($maxW) {
    while ($size > 12) {
        $box = imagettfbbox($size, 0, $font, $str);
        if ($box[4] - $box[0] <= $maxW) {
            return $size;
        }
        $size -= 2;
    }
    return $size;
};
imagettftext($img, $fit('AlbaTech SiteScanner', $bold, 58), 0, $tx, (int) ($h / 2 - 34), $text, $bold, 'AlbaTech SiteScanner');
imagettftext($img, 30, 0, $tx, (int) ($h / 2 + 28), $muted, $regular, 'Free website security & SEO check');
imagettftext($img, $fit('SSL · security headers · email · speed · A+ to F grade', $regular, 26), 0, $tx, (int) ($h / 2 + 84), $accent, $regular, 'SSL · security headers · email · speed · A+ to F grade');

if (!imagepng($img, $out)) {
    fwrite(STDERR, "Could not write $out\n");
    exit(1);
}
imagedestroy($img);
echo "Wrote $out (" . round(filesize($out) / 1024) . " KB)\n";
