ENTRY(payload_entry)

SECTIONS
{
    . = 0;
    .text.entry : { *(.text.entry) }
    .text       : { *(.text*) }
    .rodata     : { *(.rodata*) }
    . = ALIGN(8);
    __payload_end = .;

    /*
     * payload-এ কোনো writable static/data নেই (সব state kpm_ctx_t-তে বা
     * স্ট্যাক-লোকাল স্ট্রাক্টে)। .data/.bss/.got/.rela কিছু থাকলে সেটা
     * হয় RX পেজে write fault করাবে, নয়তো payload_code_len-এর বাইরে
     * চলে যাবে। তাই এগুলো discard — কিছু থাকলে লিংকার এরর দেবে,
     * সাথে সাথে ধরা পড়বে।
     */
    /DISCARD/ : {
        *(.comment*) *(.note*) *(.eh_frame*) *(.llvm_addrsig*)
        *(.dynamic*) *(.interp*)
        *(.data*) *(.bss*) *(.got*) *(.got.plt*) *(.data.rel.ro*)
        *(.rela*) *(.rel*)
    }
}
