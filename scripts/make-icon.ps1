# Generates assets\powrx.ico (multi-size PNG-compressed ICO) for PowrX.
# Requires Windows PowerShell 5.1+ with System.Drawing.

param(
    [string]$Output = (Join-Path $PSScriptRoot '..\assets\powrx.ico')
)

Add-Type -AssemblyName System.Drawing

function New-RoundRectPath {
    param([float]$X, [float]$Y, [float]$W, [float]$H, [float]$R)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $R * 2
    $path.AddArc($X, $Y, $d, $d, 180, 90)
    $path.AddArc($X + $W - $d, $Y, $d, $d, 270, 90)
    $path.AddArc($X + $W - $d, $Y + $H - $d, $d, $d, 0, 90)
    $path.AddArc($X, $Y + $H - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-IconPng {
    param([int]$Size)
    $bmp = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = [float]$Size
    $pad = $s * 0.035
    $tile = New-RoundRectPath $pad $pad ($s - 2 * $pad) ($s - 2 * $pad) ($s * 0.22)

    $surface = [System.Drawing.Color]::FromArgb(255, 0x11, 0x17, 0x1D)
    $border = [System.Drawing.Color]::FromArgb(255, 0x3A, 0x48, 0x56)
    $text = [System.Drawing.Color]::FromArgb(255, 0xE8, 0xED, 0xF1)
    $info = [System.Drawing.Color]::FromArgb(255, 0x8C, 0xB7, 0xDA)

    $surfaceBrush = New-Object System.Drawing.SolidBrush($surface)
    $g.FillPath($surfaceBrush, $tile)
    $borderPen = New-Object System.Drawing.Pen($border, [Math]::Max(1.0, $s * 0.018))
    $g.DrawPath($borderPen, $tile)

    $c = $s * 0.5
    $outer = $s * 0.275
    $ringPen = New-Object System.Drawing.Pen($text, [Math]::Max(1.5, $s * 0.052))
    $ringPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $ringPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $g.DrawEllipse($ringPen, $c - $outer, $c - $outer, $outer * 2, $outer * 2)

    $spokePen = New-Object System.Drawing.Pen($text, [Math]::Max(1.5, $s * 0.05))
    $spokePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $spokePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    for ($k = 0; $k -lt 4; $k++) {
        $a = [Math]::PI / 4 + $k * [Math]::PI / 2
        $dx = [Math]::Cos($a)
        $dy = [Math]::Sin($a)
        $x1 = $c + $dx * ($outer * 0.30)
        $y1 = $c + $dy * ($outer * 0.30)
        $x2 = $c + $dx * ($outer * 0.98)
        $y2 = $c + $dy * ($outer * 0.98)
        $g.DrawLine($spokePen, [float]$x1, [float]$y1, [float]$x2, [float]$y2)
    }

    $hubR = $outer * 0.28
    $hubBrush = New-Object System.Drawing.SolidBrush($info)
    $g.FillEllipse($hubBrush, $c - $hubR, $c - $hubR, $hubR * 2, $hubR * 2)

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()

    $ms.Dispose()
    $hubBrush.Dispose()
    $spokePen.Dispose()
    $ringPen.Dispose()
    $borderPen.Dispose()
    $surfaceBrush.Dispose()
    $tile.Dispose()
    $g.Dispose()
    $bmp.Dispose()
    return ,$bytes
}

$sizes = @(16, 24, 32, 48, 64, 128, 256)
$frames = @()
foreach ($size in $sizes) {
    $frames += ,(New-IconPng -Size $size)
}

$outFull = [System.IO.Path]::GetFullPath($Output)
$dir = [System.IO.Path]::GetDirectoryName($outFull)
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }

$fs = [System.IO.File]::Create($outFull)
$bw = New-Object System.IO.BinaryWriter($fs)
$bw.Write([UInt16]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]$sizes.Count)

$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $size = $sizes[$i]
    $len = $frames[$i].Length
    $dim = if ($size -ge 256) { 0 } else { $size }
    $bw.Write([Byte]$dim)
    $bw.Write([Byte]$dim)
    $bw.Write([Byte]0)
    $bw.Write([Byte]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]32)
    $bw.Write([UInt32]$len)
    $bw.Write([UInt32]$offset)
    $offset += $len
}
foreach ($frame in $frames) {
    $bw.Write($frame)
}
$bw.Flush()
$bw.Close()
$fs.Close()
Write-Host "Wrote $outFull ($((Get-Item $outFull).Length) bytes)"
