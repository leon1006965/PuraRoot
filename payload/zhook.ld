/* Everything the hook needs lives in one packed section inside the
 * dead VA gap of stock app_process64's RX segment [0x3250, 0x4000).
 * objcopy -O binary then yields exactly the bytes to splice in. */
SECTIONS
{
	. = 0x3250;
	.text : {
		*(.text*)
		*(.rodata*)
		*(.data*)
		*(.got*)
	}
	/DISCARD/ : {
		*(.comment)
		*(.note*)
		*(.eh_frame*)
		*(.gnu*)
		*(.interp)
	}
}
