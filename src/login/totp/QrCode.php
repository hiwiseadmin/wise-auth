<?php
declare(strict_types=1);

namespace wise\login\totp;

/**
 * 纯 PHP QR Code 生成器（Model 2 / 字节模式 / 纠错等级 M / 版本 1~15）
 *
 * 设计目标：
 *  - 零外部依赖：不依赖 wise-qrcode / endroid/qr-code / GD 扩展也能生成可扫描二维码；
 *  - 默认输出 PNG data URI（GD 可用时），GD 不可用时退回 SVG data URI；
 *  - 供 TotpManager::getQrDataUri() 作为「未安装 wise-qrcode」时的真实二维码实现
 *    （旧实现退回的占位 SVG 只展示 URI 文本，无法扫码）。
 *
 * 实现遵循 ISO/IEC 18004（QR Code Model 2）：
 *  - 字节模式（UTF-8 文本按字节写入），纠错等级 M；
 *  - Reed-Solomon 纠错（GF(256), 本原多项式 0x11D）与分块交织；
 *  - 8 种掩码按罚分规则自动择优。
 */
final class QrCode
{
    /** 纠错等级 M：每块纠错码字数（索引 = 版本 1..15） */
    private const ECC_PER_BLOCK = [
        0,
        10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24,
    ];

    /** 纠错等级 M：块数量（索引 = 版本 1..15） */
    private const NUM_BLOCKS = [
        0,
        1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10,
    ];

    /** 各版本总码字数（数据码字 + 纠错码字，索引 = 版本 1..15） */
    private const TOTAL_CODEWORDS = [
        0,
        26, 44, 70, 100, 134, 172, 196, 242, 292, 346, 404, 466, 532, 581, 655,
    ];

    /** 各版本对齐图案中心坐标 */
    private const ALIGNMENT_PATTERN_POS = [
        1  => [],
        2  => [6, 18],
        3  => [6, 22],
        4  => [6, 26],
        5  => [6, 30],
        6  => [6, 34],
        7  => [6, 22, 38],
        8  => [6, 24, 42],
        9  => [6, 26, 46],
        10 => [6, 28, 50],
        11 => [6, 30, 54],
        12 => [6, 32, 58],
        13 => [6, 34, 62],
        14 => [6, 26, 46, 66],
        15 => [6, 26, 48, 70],
    ];

    /** @var array<int,int>|null GF(256) 指数表 */
    private static ?array $gfExp = null;

    /** @var array<int,int>|null GF(256) 对数表 */
    private static ?array $gfLog = null;

    private int $size;

    /** @var array<int,array<int,bool>> 行优先：modules[y][x] */
    private array $modules;

    /** @var array<int,array<int,bool>> 功能图案标记（不参与掩码与数据写入） */
    private array $isFunction;

    private function __construct(private int $version)
    {
        $this->size = 17 + 4 * $version;
        $row = array_fill(0, $this->size, false);
        $this->modules = array_fill(0, $this->size, $row);
        $this->isFunction = array_fill(0, $this->size, $row);
    }

    /**
     * 生成二维码模块矩阵（true = 黑点）
     *
     * @return array<int,array<int,bool>> 行优先 modules[y][x]
     */
    public static function matrix(string $text): array
    {
        return self::build($text)->modules;
    }

    /**
     * 生成 SVG 字符串
     */
    public static function toSvg(string $text, int $scale = 6, int $border = 4): string
    {
        return self::build($text)->renderSvg($scale, $border);
    }

    /**
     * 生成可直接用于 <img src> 的 data URI
     *
     * 优先 PNG（GD 可用时，兼容性最好），否则 SVG。
     */
    public static function toDataUri(string $text, int $scale = 6, int $border = 4): string
    {
        $qr = self::build($text);

        if (function_exists('imagecreatetruecolor') && function_exists('imagepng')) {
            $png = $qr->renderPng($scale, $border);
            if ($png !== null) {
                return 'data:image/png;base64,' . base64_encode($png);
            }
        }

        return 'data:image/svg+xml;base64,' . base64_encode($qr->renderSvg($scale, $border));
    }

    private static function build(string $text): self
    {
        $bytes = $text === '' ? [] : (array_values(unpack('C*', $text) ?: []));
        $version = self::selectVersion(count($bytes));
        $dataCodewords = self::encodeData($bytes, $version);
        $allCodewords = self::interleave($dataCodewords, $version);

        $qr = new self($version);
        $qr->drawFunctionPatterns();
        $qr->drawCodewords($allCodewords);

        $bestMask = 0;
        $bestPenalty = PHP_INT_MAX;
        for ($mask = 0; $mask < 8; $mask++) {
            $qr->applyMask($mask);
            $qr->drawFormatBits($mask);
            $penalty = $qr->penaltyScore();
            if ($penalty < $bestPenalty) {
                $bestPenalty = $penalty;
                $bestMask = $mask;
            }
            $qr->applyMask($mask);
        }

        $qr->applyMask($bestMask);
        $qr->drawFormatBits($bestMask);

        return $qr;
    }

    private static function selectVersion(int $length): int
    {
        for ($v = 1; $v <= 15; $v++) {
            $dataCodewords = self::TOTAL_CODEWORDS[$v]
                - self::ECC_PER_BLOCK[$v] * self::NUM_BLOCKS[$v];
            $countBits = $v <= 9 ? 8 : 16;
            $neededBits = 4 + $countBits + $length * 8;

            if ($neededBits <= $dataCodewords * 8) {
                return $v;
            }
        }

        throw new \InvalidArgumentException('QR code data too long');
    }

    /**
     * @param int[] $bytes
     * @return int[] 数据码字
     */
    private static function encodeData(array $bytes, int $version): array
    {
        $dataCodewords = self::TOTAL_CODEWORDS[$version]
            - self::ECC_PER_BLOCK[$version] * self::NUM_BLOCKS[$version];
        $capacityBits = $dataCodewords * 8;
        $countBits = $version <= 9 ? 8 : 16;

        $bits = [];
        self::appendBits($bits, 0b0100, 4);
        self::appendBits($bits, count($bytes), $countBits);
        foreach ($bytes as $byte) {
            self::appendBits($bits, $byte, 8);
        }

        $terminator = min(4, $capacityBits - count($bits));
        for ($i = 0; $i < $terminator; $i++) {
            $bits[] = 0;
        }
        while (count($bits) % 8 !== 0) {
            $bits[] = 0;
        }

        $data = [];
        $totalBits = count($bits);
        for ($i = 0; $i < $totalBits; $i += 8) {
            $byte = 0;
            for ($j = 0; $j < 8; $j++) {
                $byte = ($byte << 1) | $bits[$i + $j];
            }
            $data[] = $byte;
        }

        $pad = [0xEC, 0x11];
        $padIndex = 0;
        while (count($data) < $dataCodewords) {
            $data[] = $pad[$padIndex % 2];
            $padIndex++;
        }

        return $data;
    }

    /**
     * @param int[] $bits
     */
    private static function appendBits(array &$bits, int $value, int $length): void
    {
        for ($i = $length - 1; $i >= 0; $i--) {
            $bits[] = ($value >> $i) & 1;
        }
    }

    /**
     * 分块、计算 Reed-Solomon 纠错码并交织
     *
     * @param int[] $dataCodewords
     * @return int[]
     */
    private static function interleave(array $dataCodewords, int $version): array
    {
        $eccLen = self::ECC_PER_BLOCK[$version];
        $numBlocks = self::NUM_BLOCKS[$version];
        $rawCodewords = self::TOTAL_CODEWORDS[$version];

        $numShortBlocks = $numBlocks - ($rawCodewords % $numBlocks);
        $shortBlockLen = intdiv($rawCodewords, $numBlocks);

        $blocks = [];
        $offset = 0;
        for ($i = 0; $i < $numBlocks; $i++) {
            $dataLen = $shortBlockLen - $eccLen + ($i >= $numShortBlocks ? 1 : 0);
            $blockData = array_slice($dataCodewords, $offset, $dataLen);
            $offset += $dataLen;
            $blocks[] = [
                'data' => $blockData,
                'ecc'  => self::rsEncode($blockData, $eccLen),
            ];
        }

        $result = [];
        $maxDataLen = $shortBlockLen - $eccLen + ($numShortBlocks < $numBlocks ? 1 : 0);
        for ($i = 0; $i < $maxDataLen; $i++) {
            foreach ($blocks as $block) {
                if (isset($block['data'][$i])) {
                    $result[] = $block['data'][$i];
                }
            }
        }
        for ($i = 0; $i < $eccLen; $i++) {
            foreach ($blocks as $block) {
                $result[] = $block['ecc'][$i];
            }
        }

        return $result;
    }

    /**
     * @param int[] $data
     * @return int[] 纠错码字
     */
    private static function rsEncode(array $data, int $eccLen): array
    {
        self::initGf();

        $gen = [1];
        for ($i = 0; $i < $eccLen; $i++) {
            $root = self::$gfExp[$i];
            $next = array_fill(0, count($gen) + 1, 0);
            foreach ($gen as $j => $coef) {
                $next[$j] ^= $coef;
                $next[$j + 1] ^= self::gfMul($coef, $root);
            }
            $gen = $next;
        }

        $rem = array_merge($data, array_fill(0, $eccLen, 0));
        $dataLen = count($data);
        for ($i = 0; $i < $dataLen; $i++) {
            $coef = $rem[$i];
            if ($coef === 0) {
                continue;
            }
            foreach ($gen as $j => $g) {
                $rem[$i + $j] ^= self::gfMul($g, $coef);
            }
        }

        return array_slice($rem, $dataLen, $eccLen);
    }

    private static function initGf(): void
    {
        if (self::$gfExp !== null) {
            return;
        }

        $exp = array_fill(0, 512, 0);
        $log = array_fill(0, 256, 0);
        $x = 1;
        for ($i = 0; $i < 255; $i++) {
            $exp[$i] = $x;
            $log[$x] = $i;
            $x <<= 1;
            if ($x & 0x100) {
                $x ^= 0x11D;
            }
        }
        for ($i = 255; $i < 512; $i++) {
            $exp[$i] = $exp[$i - 255];
        }

        self::$gfExp = $exp;
        self::$gfLog = $log;
    }

    private static function gfMul(int $a, int $b): int
    {
        if ($a === 0 || $b === 0) {
            return 0;
        }
        self::initGf();

        return self::$gfExp[self::$gfLog[$a] + self::$gfLog[$b]];
    }

    private function setFunction(int $x, int $y, bool $dark): void
    {
        if ($x < 0 || $x >= $this->size || $y < 0 || $y >= $this->size) {
            return;
        }
        $this->modules[$y][$x] = $dark;
        $this->isFunction[$y][$x] = true;
    }

    private function drawFunctionPatterns(): void
    {
        for ($i = 0; $i < $this->size; $i++) {
            $this->setFunction(6, $i, $i % 2 === 0);
            $this->setFunction($i, 6, $i % 2 === 0);
        }

        $this->drawFinderPattern(3, 3);
        $this->drawFinderPattern($this->size - 4, 3);
        $this->drawFinderPattern(3, $this->size - 4);

        $pos = self::ALIGNMENT_PATTERN_POS[$this->version] ?? [];
        $n = count($pos);
        for ($i = 0; $i < $n; $i++) {
            for ($j = 0; $j < $n; $j++) {
                if (($i === 0 && $j === 0)
                    || ($i === 0 && $j === $n - 1)
                    || ($i === $n - 1 && $j === 0)
                ) {
                    continue;
                }
                $this->drawAlignmentPattern($pos[$i], $pos[$j]);
            }
        }

        $this->drawFormatBits(0);
        $this->drawVersion();
    }

    private function drawFinderPattern(int $x, int $y): void
    {
        for ($dy = -4; $dy <= 4; $dy++) {
            for ($dx = -4; $dx <= 4; $dx++) {
                $dist = max(abs($dx), abs($dy));
                $this->setFunction($x + $dx, $y + $dy, $dist !== 2 && $dist !== 4);
            }
        }
    }

    private function drawAlignmentPattern(int $x, int $y): void
    {
        for ($dy = -2; $dy <= 2; $dy++) {
            for ($dx = -2; $dx <= 2; $dx++) {
                $dist = max(abs($dx), abs($dy));
                $this->setFunction($x + $dx, $y + $dy, $dist !== 1);
            }
        }
    }

    /**
     * 写入格式信息（纠错等级 M 的格式位为 00）
     */
    private function drawFormatBits(int $mask): void
    {
        $data = $mask;
        $rem = $data;
        for ($i = 0; $i < 10; $i++) {
            $rem = ($rem << 1) ^ ((($rem >> 9) & 1) * 0x537);
        }
        $bits = (($data << 10) | $rem) ^ 0x5412;

        $bit = static fn (int $i): bool => (($bits >> $i) & 1) !== 0;

        for ($i = 0; $i <= 5; $i++) {
            $this->setFunction(8, $i, $bit($i));
        }
        $this->setFunction(8, 7, $bit(6));
        $this->setFunction(8, 8, $bit(7));
        $this->setFunction(7, 8, $bit(8));
        for ($i = 9; $i <= 14; $i++) {
            $this->setFunction(14 - $i, 8, $bit($i));
        }

        for ($i = 0; $i < 8; $i++) {
            $this->setFunction($this->size - 1 - $i, 8, $bit($i));
        }
        for ($i = 8; $i <= 14; $i++) {
            $this->setFunction(8, $this->size - 15 + $i, $bit($i));
        }
        $this->setFunction(8, $this->size - 8, true);
    }

    /**
     * 写入版本信息（版本 >= 7）
     */
    private function drawVersion(): void
    {
        if ($this->version < 7) {
            return;
        }

        $rem = $this->version;
        for ($i = 0; $i < 12; $i++) {
            $rem = ($rem << 1) ^ ((($rem >> 11) & 1) * 0x1F25);
        }
        $bits = ($this->version << 12) | $rem;

        for ($i = 0; $i < 18; $i++) {
            $dark = (($bits >> $i) & 1) !== 0;
            $a = $this->size - 11 + $i % 3;
            $b = intdiv($i, 3);
            $this->setFunction($a, $b, $dark);
            $this->setFunction($b, $a, $dark);
        }
    }

    /**
     * 按蛇形路径写入数据与纠错码字
     *
     * @param int[] $codewords
     */
    private function drawCodewords(array $codewords): void
    {
        $bitsLen = count($codewords) * 8;
        $i = 0;

        for ($right = $this->size - 1; $right >= 1; $right -= 2) {
            if ($right === 6) {
                $right = 5;
            }
            for ($vert = 0; $vert < $this->size; $vert++) {
                for ($j = 0; $j < 2; $j++) {
                    $x = $right - $j;
                    $upward = (($right + 1) & 2) === 0;
                    $y = $upward ? ($this->size - 1 - $vert) : $vert;

                    if (!$this->isFunction[$y][$x] && $i < $bitsLen) {
                        $byte = $codewords[$i >> 3];
                        $this->modules[$y][$x] = (($byte >> (7 - ($i & 7))) & 1) !== 0;
                        $i++;
                    }
                }
            }
        }
    }

    private function applyMask(int $mask): void
    {
        for ($y = 0; $y < $this->size; $y++) {
            for ($x = 0; $x < $this->size; $x++) {
                if (!$this->isFunction[$y][$x] && self::maskBit($mask, $x, $y)) {
                    $this->modules[$y][$x] = !$this->modules[$y][$x];
                }
            }
        }
    }

    private static function maskBit(int $mask, int $x, int $y): bool
    {
        return match ($mask) {
            0 => (($x + $y) % 2) === 0,
            1 => ($y % 2) === 0,
            2 => ($x % 3) === 0,
            3 => (($x + $y) % 3) === 0,
            4 => ((intdiv($x, 3) + intdiv($y, 2)) % 2) === 0,
            5 => (($x * $y) % 2 + ($x * $y) % 3) === 0,
            6 => ((($x * $y) % 2 + ($x * $y) % 3) % 2) === 0,
            7 => ((($x + $y) % 2 + ($x * $y) % 3) % 2) === 0,
            default => false,
        };
    }

    /**
     * 掩码罚分（ISO 18004 四条规则）
     */
    private function penaltyScore(): int
    {
        $size = $this->size;
        $penalty = 0;

        for ($y = 0; $y < $size; $y++) {
            $runColor = false;
            $runLen = 0;
            for ($x = 0; $x < $size; $x++) {
                $color = $this->modules[$y][$x];
                if ($x === 0 || $color !== $runColor) {
                    $runColor = $color;
                    $runLen = 1;
                } else {
                    $runLen++;
                    if ($runLen === 5) {
                        $penalty += 3;
                    } elseif ($runLen > 5) {
                        $penalty += 1;
                    }
                }
            }
        }
        for ($x = 0; $x < $size; $x++) {
            $runColor = false;
            $runLen = 0;
            for ($y = 0; $y < $size; $y++) {
                $color = $this->modules[$y][$x];
                if ($y === 0 || $color !== $runColor) {
                    $runColor = $color;
                    $runLen = 1;
                } else {
                    $runLen++;
                    if ($runLen === 5) {
                        $penalty += 3;
                    } elseif ($runLen > 5) {
                        $penalty += 1;
                    }
                }
            }
        }

        for ($y = 0; $y < $size - 1; $y++) {
            for ($x = 0; $x < $size - 1; $x++) {
                $c = $this->modules[$y][$x];
                if ($c === $this->modules[$y][$x + 1]
                    && $c === $this->modules[$y + 1][$x]
                    && $c === $this->modules[$y + 1][$x + 1]
                ) {
                    $penalty += 3;
                }
            }
        }

        $pattern1 = [true, false, true, true, true, false, true, false, false, false, false];
        $pattern2 = [false, false, false, false, true, false, true, true, true, false, true];
        for ($y = 0; $y < $size; $y++) {
            for ($x = 0; $x <= $size - 11; $x++) {
                $m1 = true;
                $m2 = true;
                for ($k = 0; $k < 11; $k++) {
                    $m = $this->modules[$y][$x + $k];
                    if ($m !== $pattern1[$k]) {
                        $m1 = false;
                    }
                    if ($m !== $pattern2[$k]) {
                        $m2 = false;
                    }
                    if (!$m1 && !$m2) {
                        break;
                    }
                }
                if ($m1 || $m2) {
                    $penalty += 40;
                }
            }
        }
        for ($x = 0; $x < $size; $x++) {
            for ($y = 0; $y <= $size - 11; $y++) {
                $m1 = true;
                $m2 = true;
                for ($k = 0; $k < 11; $k++) {
                    $m = $this->modules[$y + $k][$x];
                    if ($m !== $pattern1[$k]) {
                        $m1 = false;
                    }
                    if ($m !== $pattern2[$k]) {
                        $m2 = false;
                    }
                    if (!$m1 && !$m2) {
                        break;
                    }
                }
                if ($m1 || $m2) {
                    $penalty += 40;
                }
            }
        }

        $dark = 0;
        for ($y = 0; $y < $size; $y++) {
            for ($x = 0; $x < $size; $x++) {
                if ($this->modules[$y][$x]) {
                    $dark++;
                }
            }
        }
        $total = $size * $size;
        $k = intdiv(abs($dark * 20 - $total * 10) + $total - 1, $total);
        $penalty += $k * 10;

        return $penalty;
    }

    private function renderSvg(int $scale, int $border): string
    {
        $scale = max(1, $scale);
        $border = max(0, $border);
        $dim = $this->size + 2 * $border;

        $path = '';
        for ($y = 0; $y < $this->size; $y++) {
            for ($x = 0; $x < $this->size; $x++) {
                if ($this->modules[$y][$x]) {
                    $px = $x + $border;
                    $py = $y + $border;
                    $path .= "M{$px},{$py}h1v1h-1z";
                }
            }
        }

        $pxSize = $dim * $scale;

        return '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
            . '<svg xmlns="http://www.w3.org/2000/svg" width="' . $pxSize . '" height="' . $pxSize
            . '" viewBox="0 0 ' . $dim . ' ' . $dim . '" shape-rendering="crispEdges">'
            . '<rect width="' . $dim . '" height="' . $dim . '" fill="#ffffff"/>'
            . '<path d="' . $path . '" fill="#000000"/>'
            . '</svg>';
    }

    private function renderPng(int $scale, int $border): ?string
    {
        $scale = max(1, $scale);
        $border = max(0, $border);
        $dim = $this->size + 2 * $border;
        $pxSize = $dim * $scale;

        $img = @imagecreatetruecolor($pxSize, $pxSize);
        if ($img === false) {
            return null;
        }

        $white = imagecolorallocate($img, 255, 255, 255);
        $black = imagecolorallocate($img, 0, 0, 0);
        if ($white === false || $black === false) {
            imagedestroy($img);
            return null;
        }
        imagefilledrectangle($img, 0, 0, $pxSize - 1, $pxSize - 1, $white);

        for ($y = 0; $y < $this->size; $y++) {
            for ($x = 0; $x < $this->size; $x++) {
                if (!$this->modules[$y][$x]) {
                    continue;
                }
                $x1 = ($x + $border) * $scale;
                $y1 = ($y + $border) * $scale;
                imagefilledrectangle($img, $x1, $y1, $x1 + $scale - 1, $y1 + $scale - 1, $black);
            }
        }

        ob_start();
        $ok = imagepng($img);
        $data = ob_get_clean();
        imagedestroy($img);

        return ($ok && is_string($data) && $data !== '') ? $data : null;
    }
}
