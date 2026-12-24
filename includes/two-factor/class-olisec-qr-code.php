<?php
/**
 * Minimal QR code encoder (byte mode, error correction level M, versions 1-20).
 *
 * Generates enrolment QR codes on the server, without any external service or JavaScript.
 *
 * This is a reduced PHP port of the "QR Code generator library" by Project Nayuki
 * (https://www.nayuki.io/page/qr-code-generator-library), whose structure it follows:
 * capacity tables, Reed-Solomon divisor and remainder, function patterns, codeword
 * placement, masking and penalty scoring. The original is released under the MIT License,
 * which is compatible with the GPL; its notice is reproduced below and in CREDITS.txt.
 *
 * Copyright (c) Project Nayuki. (MIT License)
 * https://www.nayuki.io/page/qr-code-generator-library
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to
 * use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
 * the Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 * - The above copyright notice and this permission notice shall be included in
 *   all copies or substantial portions of the Software.
 * - The Software is provided "as is", without warranty of any kind, express or
 *   implied, including but not limited to the warranties of merchantability,
 *   fitness for a particular purpose and noninfringement. In no event shall the
 *   authors or copyright holders be liable for any claim, damages or other
 *   liability, whether in an action of contract, tort or otherwise, arising from,
 *   out of or in connection with the Software or the use or other dealings in the
 *   Software.
 *
 * Modifications (PHP port, byte mode and level M only, SVG output) are part of
 * Oli Security & 2FA and distributed under GPL-2.0-or-later.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * QR code encoder rendering to SVG.
 */
class Olisec_QR_Code {

	/**
	 * Error correction codewords per block for level M, indexed by version.
	 *
	 * @var int[]
	 */
	const ECC_PER_BLOCK = array( -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26 );

	/**
	 * Number of error correction blocks for level M, indexed by version.
	 *
	 * @var int[]
	 */
	const NUM_BLOCKS = array( -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16 );

	const MAX_VERSION = 20;

	/**
	 * Version (1-20).
	 *
	 * @var int
	 */
	private $version;

	/**
	 * Width/height in modules.
	 *
	 * @var int
	 */
	private $size;

	/**
	 * Module colours, [y][x], true = dark.
	 *
	 * @var bool[][]
	 */
	private $modules = array();

	/**
	 * Function pattern flags, [y][x].
	 *
	 * @var bool[][]
	 */
	private $is_function = array();

	/**
	 * Encodes text.
	 *
	 * @param string $text Text (UTF-8 bytes are encoded as-is).
	 * @return Olisec_QR_Code
	 * @throws InvalidArgumentException When the text is too long.
	 */
	public static function encode( $text ) {
		$text  = (string) $text;
		$bytes = '' === $text ? array() : array_values( unpack( 'C*', $text ) );
		$len   = count( $bytes );

		for ( $version = 1; $version <= self::MAX_VERSION; $version++ ) {
			$capacity = self::num_data_codewords( $version ) * 8;
			$needed   = 4 + ( $version <= 9 ? 8 : 16 ) + 8 * $len;
			if ( $needed <= $capacity ) {
				return new self( $version, $bytes );
			}
		}

		throw new InvalidArgumentException( 'Data too long for a QR code.' );
	}

	/**
	 * Builds the symbol.
	 *
	 * @param int   $version Version.
	 * @param int[] $bytes   Data bytes.
	 */
	private function __construct( $version, array $bytes ) {
		$this->version = $version;
		$this->size    = $version * 4 + 17;

		$row               = array_fill( 0, $this->size, false );
		$this->modules     = array_fill( 0, $this->size, $row );
		$this->is_function = array_fill( 0, $this->size, $row );

		$this->draw_function_patterns();
		$codewords = $this->add_ecc_and_interleave( $this->data_codewords( $bytes ) );
		$this->draw_codewords( $codewords );

		$best_mask    = 0;
		$best_penalty = PHP_INT_MAX;
		for ( $mask = 0; $mask < 8; $mask++ ) {
			$this->apply_mask( $mask );
			$this->draw_format_bits( $mask );
			$penalty = $this->penalty_score();
			if ( $penalty < $best_penalty ) {
				$best_mask    = $mask;
				$best_penalty = $penalty;
			}
			$this->apply_mask( $mask );
		}

		$this->apply_mask( $best_mask );
		$this->draw_format_bits( $best_mask );
	}

	/**
	 * Symbol size in modules.
	 *
	 * @return int
	 */
	public function get_size() {
		return $this->size;
	}

	/**
	 * Version.
	 *
	 * @return int
	 */
	public function get_version() {
		return $this->version;
	}

	/**
	 * Whether the module at (x, y) is dark.
	 *
	 * @param int $x Column.
	 * @param int $y Row.
	 * @return bool
	 */
	public function is_dark( $x, $y ) {
		return $x >= 0 && $y >= 0 && $x < $this->size && $y < $this->size && $this->modules[ $y ][ $x ];
	}

	/**
	 * Renders the symbol as an SVG string.
	 *
	 * @param int    $pixel_size Rendered width/height in pixels.
	 * @param int    $margin     Quiet zone in modules.
	 * @param string $label      Accessible label.
	 * @return string
	 */
	public function to_svg( $pixel_size = 200, $margin = 4, $label = '' ) {
		$total = $this->size + 2 * $margin;
		$path  = '';
		for ( $y = 0; $y < $this->size; $y++ ) {
			for ( $x = 0; $x < $this->size; $x++ ) {
				if ( $this->modules[ $y ][ $x ] ) {
					$path .= 'M' . ( $x + $margin ) . ',' . ( $y + $margin ) . 'h1v1h-1z';
				}
			}
		}

		return sprintf(
			'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %1$d %1$d" width="%2$d" height="%2$d" role="img" aria-label="%3$s" shape-rendering="crispEdges"><rect width="%1$d" height="%1$d" fill="#ffffff"/><path d="%4$s" fill="#000000"/></svg>',
			$total,
			(int) $pixel_size,
			esc_attr( $label ),
			$path
		);
	}

	/**
	 * Raw data modules available in a version (data + ECC, excluding function patterns).
	 *
	 * @param int $ver Version.
	 * @return int
	 */
	private static function num_raw_data_modules( $ver ) {
		$result = ( 16 * $ver + 128 ) * $ver + 64;
		if ( $ver >= 2 ) {
			$num_align = intdiv( $ver, 7 ) + 2;
			$result   -= ( 25 * $num_align - 10 ) * $num_align - 55;
			if ( $ver >= 7 ) {
				$result -= 36;
			}
		}
		return $result;
	}

	/**
	 * Data codewords (excluding ECC) for a version at level M.
	 *
	 * @param int $ver Version.
	 * @return int
	 */
	private static function num_data_codewords( $ver ) {
		return intdiv( self::num_raw_data_modules( $ver ), 8 ) - self::ECC_PER_BLOCK[ $ver ] * self::NUM_BLOCKS[ $ver ];
	}

	/**
	 * Builds data codewords: byte mode segment, terminator and padding.
	 *
	 * @param int[] $bytes Data.
	 * @return int[]
	 */
	private function data_codewords( array $bytes ) {
		$bits = array();
		$push = static function ( $value, $length ) use ( &$bits ) {
			for ( $i = $length - 1; $i >= 0; $i-- ) {
				$bits[] = ( $value >> $i ) & 1;
			}
		};

		$push( 0x4, 4 );
		$push( count( $bytes ), $this->version <= 9 ? 8 : 16 );
		foreach ( $bytes as $byte ) {
			$push( $byte, 8 );
		}

		$capacity = self::num_data_codewords( $this->version ) * 8;
		$push( 0, min( 4, $capacity - count( $bits ) ) );
		$push( 0, ( 8 - count( $bits ) % 8 ) % 8 );

		$pad_bytes = intdiv( $capacity - count( $bits ), 8 );
		for ( $i = 0, $pad = 0xEC; $i < $pad_bytes; $i++, $pad ^= 0xEC ^ 0x11 ) {
			$push( $pad, 8 );
		}

		$codewords = array_fill( 0, intdiv( count( $bits ), 8 ), 0 );
		foreach ( $bits as $i => $bit ) {
			$codewords[ $i >> 3 ] |= $bit << ( 7 - ( $i & 7 ) );
		}
		return $codewords;
	}

	/**
	 * Splits data into blocks, appends Reed-Solomon ECC and interleaves.
	 *
	 * @param int[] $data Data codewords.
	 * @return int[]
	 */
	private function add_ecc_and_interleave( array $data ) {
		$num_blocks       = self::NUM_BLOCKS[ $this->version ];
		$ecc_len          = self::ECC_PER_BLOCK[ $this->version ];
		$raw_codewords    = intdiv( self::num_raw_data_modules( $this->version ), 8 );
		$num_short_blocks = $num_blocks - $raw_codewords % $num_blocks;
		$short_block_len  = intdiv( $raw_codewords, $num_blocks );

		$divisor = self::rs_divisor( $ecc_len );
		$blocks  = array();
		$k       = 0;
		for ( $i = 0; $i < $num_blocks; $i++ ) {
			$dat_len = $short_block_len - $ecc_len + ( $i < $num_short_blocks ? 0 : 1 );
			$dat     = array_slice( $data, $k, $dat_len );
			$k      += $dat_len;
			$ecc     = self::rs_remainder( $dat, $divisor );
			if ( $i < $num_short_blocks ) {
				$dat[] = 0;
			}
			$blocks[] = array_merge( $dat, $ecc );
		}

		$result = array();
		$length = count( $blocks[0] );
		for ( $i = 0; $i < $length; $i++ ) {
			foreach ( $blocks as $j => $block ) {
				if ( $i !== $short_block_len - $ecc_len || $j >= $num_short_blocks ) {
					$result[] = $block[ $i ];
				}
			}
		}
		return $result;
	}

	/**
	 * Reed-Solomon generator polynomial.
	 *
	 * @param int $degree Degree.
	 * @return int[]
	 */
	private static function rs_divisor( $degree ) {
		$result                = array_fill( 0, $degree, 0 );
		$result[ $degree - 1 ] = 1;

		$root = 1;
		for ( $i = 0; $i < $degree; $i++ ) {
			for ( $j = 0; $j < $degree; $j++ ) {
				$result[ $j ] = self::gf_multiply( $result[ $j ], $root );
				if ( $j + 1 < $degree ) {
					$result[ $j ] ^= $result[ $j + 1 ];
				}
			}
			$root = self::gf_multiply( $root, 0x02 );
		}
		return $result;
	}

	/**
	 * Reed-Solomon remainder.
	 *
	 * @param int[] $data    Data.
	 * @param int[] $divisor Divisor.
	 * @return int[]
	 */
	private static function rs_remainder( array $data, array $divisor ) {
		$result = array_fill( 0, count( $divisor ), 0 );
		foreach ( $data as $byte ) {
			$factor   = $byte ^ array_shift( $result );
			$result[] = 0;
			foreach ( $divisor as $i => $coef ) {
				$result[ $i ] ^= self::gf_multiply( $coef, $factor );
			}
		}
		return $result;
	}

	/**
	 * Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1.
	 *
	 * @param int $x Operand.
	 * @param int $y Operand.
	 * @return int
	 */
	private static function gf_multiply( $x, $y ) {
		$z = 0;
		for ( $i = 7; $i >= 0; $i-- ) {
			$z  = ( $z << 1 ) ^ ( ( $z >> 7 ) * 0x11D );
			$z ^= ( ( $y >> $i ) & 1 ) * $x;
		}
		return $z & 0xFF;
	}

	/**
	 * Sets a function module.
	 *
	 * @param int  $x    Column.
	 * @param int  $y    Row.
	 * @param bool $dark Dark.
	 * @return void
	 */
	private function set_function( $x, $y, $dark ) {
		$this->modules[ $y ][ $x ]     = (bool) $dark;
		$this->is_function[ $y ][ $x ] = true;
	}

	/**
	 * Draws timing, finder, alignment, format and version patterns.
	 *
	 * @return void
	 */
	private function draw_function_patterns() {
		for ( $i = 0; $i < $this->size; $i++ ) {
			$this->set_function( 6, $i, 0 === $i % 2 );
			$this->set_function( $i, 6, 0 === $i % 2 );
		}

		$this->draw_finder( 3, 3 );
		$this->draw_finder( $this->size - 4, 3 );
		$this->draw_finder( 3, $this->size - 4 );

		$positions = $this->alignment_positions();
		$count     = count( $positions );
		for ( $i = 0; $i < $count; $i++ ) {
			for ( $j = 0; $j < $count; $j++ ) {
				$corner = ( 0 === $i && 0 === $j ) || ( 0 === $i && $count - 1 === $j ) || ( $count - 1 === $i && 0 === $j );
				if ( ! $corner ) {
					$this->draw_alignment( $positions[ $i ], $positions[ $j ] );
				}
			}
		}

		$this->draw_format_bits( 0 );
		$this->draw_version();
	}

	/**
	 * Finder pattern with separator, centred on (x, y).
	 *
	 * @param int $x Column.
	 * @param int $y Row.
	 * @return void
	 */
	private function draw_finder( $x, $y ) {
		for ( $dy = -4; $dy <= 4; $dy++ ) {
			for ( $dx = -4; $dx <= 4; $dx++ ) {
				$dist = max( abs( $dx ), abs( $dy ) );
				$xx   = $x + $dx;
				$yy   = $y + $dy;
				if ( $xx >= 0 && $xx < $this->size && $yy >= 0 && $yy < $this->size ) {
					$this->set_function( $xx, $yy, 2 !== $dist && 4 !== $dist );
				}
			}
		}
	}

	/**
	 * Alignment pattern centred on (x, y).
	 *
	 * @param int $x Column.
	 * @param int $y Row.
	 * @return void
	 */
	private function draw_alignment( $x, $y ) {
		for ( $dy = -2; $dy <= 2; $dy++ ) {
			for ( $dx = -2; $dx <= 2; $dx++ ) {
				$dark = 1 !== max( abs( $dx ), abs( $dy ) );
				$this->set_function( $x + $dx, $y + $dy, $dark );
			}
		}
	}

	/**
	 * Alignment pattern centre coordinates.
	 *
	 * @return int[]
	 */
	private function alignment_positions() {
		if ( 1 === $this->version ) {
			return array();
		}
		$num_align = intdiv( $this->version, 7 ) + 2;
		$step      = (int) ceil( ( $this->version * 4 + 4 ) / ( $num_align * 2 - 2 ) ) * 2;
		$result    = array( 6 );
		for ( $i = 1, $pos = $this->size - 7; $i < $num_align; $i++, $pos -= $step ) {
			array_splice( $result, 1, 0, array( $pos ) );
		}
		return $result;
	}

	/**
	 * Draws both copies of the format information (level M).
	 *
	 * @param int $mask Mask.
	 * @return void
	 */
	private function draw_format_bits( $mask ) {
		$data = ( 0 << 3 ) | $mask; // Level M is encoded as 00.
		$rem  = $data;
		for ( $i = 0; $i < 10; $i++ ) {
			$rem = ( $rem << 1 ) ^ ( ( $rem >> 9 ) * 0x537 );
		}
		$bits = ( ( $data << 10 ) | ( $rem & 0x3FF ) ) ^ 0x5412;

		for ( $i = 0; $i <= 5; $i++ ) {
			$this->set_function( 8, $i, self::bit( $bits, $i ) );
		}
		$this->set_function( 8, 7, self::bit( $bits, 6 ) );
		$this->set_function( 8, 8, self::bit( $bits, 7 ) );
		$this->set_function( 7, 8, self::bit( $bits, 8 ) );
		for ( $i = 9; $i < 15; $i++ ) {
			$this->set_function( 14 - $i, 8, self::bit( $bits, $i ) );
		}

		for ( $i = 0; $i < 8; $i++ ) {
			$this->set_function( $this->size - 1 - $i, 8, self::bit( $bits, $i ) );
		}
		for ( $i = 8; $i < 15; $i++ ) {
			$this->set_function( 8, $this->size - 15 + $i, self::bit( $bits, $i ) );
		}
		$this->set_function( 8, $this->size - 8, true );
	}

	/**
	 * Draws version information (versions 7+).
	 *
	 * @return void
	 */
	private function draw_version() {
		if ( $this->version < 7 ) {
			return;
		}
		$rem = $this->version;
		for ( $i = 0; $i < 12; $i++ ) {
			$rem = ( $rem << 1 ) ^ ( ( $rem >> 11 ) * 0x1F25 );
		}
		$bits = ( $this->version << 12 ) | ( $rem & 0xFFF );

		for ( $i = 0; $i < 18; $i++ ) {
			$bit = self::bit( $bits, $i );
			$a   = $this->size - 11 + $i % 3;
			$b   = intdiv( $i, 3 );
			$this->set_function( $a, $b, $bit );
			$this->set_function( $b, $a, $bit );
		}
	}

	/**
	 * Places codewords in the zigzag order.
	 *
	 * @param int[] $data Codewords.
	 * @return void
	 */
	private function draw_codewords( array $data ) {
		$i     = 0;
		$total = count( $data ) * 8;
		for ( $right = $this->size - 1; $right >= 1; $right -= 2 ) {
			if ( 6 === $right ) {
				$right = 5;
			}
			for ( $vert = 0; $vert < $this->size; $vert++ ) {
				for ( $j = 0; $j < 2; $j++ ) {
					$x      = $right - $j;
					$upward = 0 === ( ( $right + 1 ) & 2 );
					$y      = $upward ? $this->size - 1 - $vert : $vert;
					if ( ! $this->is_function[ $y ][ $x ] && $i < $total ) {
						$this->modules[ $y ][ $x ] = self::bit( $data[ $i >> 3 ], 7 - ( $i & 7 ) );
						++$i;
					}
				}
			}
		}
	}

	/**
	 * XORs a mask pattern onto non-function modules (self-inverse).
	 *
	 * @param int $mask Mask 0-7.
	 * @return void
	 */
	private function apply_mask( $mask ) {
		for ( $y = 0; $y < $this->size; $y++ ) {
			for ( $x = 0; $x < $this->size; $x++ ) {
				switch ( $mask ) {
					case 0:
						$invert = 0 === ( $x + $y ) % 2;
						break;
					case 1:
						$invert = 0 === $y % 2;
						break;
					case 2:
						$invert = 0 === $x % 3;
						break;
					case 3:
						$invert = 0 === ( $x + $y ) % 3;
						break;
					case 4:
						$invert = 0 === ( intdiv( $x, 3 ) + intdiv( $y, 2 ) ) % 2;
						break;
					case 5:
						$invert = 0 === ( $x * $y % 2 + $x * $y % 3 );
						break;
					case 6:
						$invert = 0 === ( $x * $y % 2 + $x * $y % 3 ) % 2;
						break;
					default:
						$invert = 0 === ( ( $x + $y ) % 2 + $x * $y % 3 ) % 2;
						break;
				}
				if ( $invert && ! $this->is_function[ $y ][ $x ] ) {
					$this->modules[ $y ][ $x ] = ! $this->modules[ $y ][ $x ];
				}
			}
		}
	}

	/**
	 * Penalty score used to choose the mask (rules N1-N4, simplified N3).
	 *
	 * @return int
	 */
	private function penalty_score() {
		$score = 0;
		$size  = $this->size;
		$m     = $this->modules;

		for ( $pass = 0; $pass < 2; $pass++ ) {
			for ( $a = 0; $a < $size; $a++ ) {
				$run   = 1;
				$line  = array();
				$color = null;
				for ( $b = 0; $b < $size; $b++ ) {
					$cell   = 0 === $pass ? $m[ $a ][ $b ] : $m[ $b ][ $a ];
					$line[] = $cell ? '1' : '0';
					if ( $cell === $color ) {
						++$run;
					} else {
						if ( $run >= 5 ) {
							$score += 3 + ( $run - 5 );
						}
						$run   = 1;
						$color = $cell;
					}
				}
				if ( $run >= 5 ) {
					$score += 3 + ( $run - 5 );
				}
				$line   = implode( '', $line );
				$score += 40 * ( substr_count( $line, '10111010000' ) + substr_count( $line, '00001011101' ) );
			}
		}

		for ( $y = 0; $y < $size - 1; $y++ ) {
			for ( $x = 0; $x < $size - 1; $x++ ) {
				$c = $m[ $y ][ $x ];
				if ( $c === $m[ $y ][ $x + 1 ] && $c === $m[ $y + 1 ][ $x ] && $c === $m[ $y + 1 ][ $x + 1 ] ) {
					$score += 3;
				}
			}
		}

		$dark = 0;
		foreach ( $m as $row ) {
			$dark += count( array_filter( $row ) );
		}
		$total  = $size * $size;
		$k      = (int) ceil( abs( $dark * 20 - $total * 10 ) / $total ) - 1;
		$score += max( 0, $k ) * 10;

		return $score;
	}

	/**
	 * Bit i of x.
	 *
	 * @param int $x Value.
	 * @param int $i Bit index.
	 * @return bool
	 */
	private static function bit( $x, $i ) {
		return 0 !== ( ( $x >> $i ) & 1 );
	}
}
