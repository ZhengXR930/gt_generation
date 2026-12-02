set pagination off
set confirm off
set breakpoint pending on
set follow-exec-mode same
set follow-fork-mode parent
set detach-on-fork on
break spng.c:360
commands
 silent
 printf "SOURCE_NODE read_header_line360\\n"
 printf "ctx=%p data_size=%lu bytes_read=%lu data=%p\\n",$rdi,*(unsigned long*)$rdi,*(unsigned long*)($rdi+8),*(void**)($rdi+16)
 x/40bx *(void**)($rdi+16)
 bt 12
 disable 1
 continue
end
break read_header
commands
 silent
 printf "SOURCE_NODE read_header_entry\\n"
 bt 12
 disable 2
 continue
end
run /tmp/poc
