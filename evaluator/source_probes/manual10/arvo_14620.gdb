set pagination off
set confirm off
set breakpoint pending on
set follow-exec-mode same
set follow-fork-mode parent
set detach-on-fork on
break src/ua_types_encoding_json.c:3269
commands
 silent
 printf "SOURCE_NODE tokenize_line3269\\n"
 printf "parseCtx=%p src=%p src_length=%lu src_data=%p\\n",$rdi,$rdx,*(unsigned long*)$rdx,*(void**)($rdx+8)
 x/32bx *(void**)($rdx+8)
 printf "tokenCount=%d index=%u\\n",*(int*)($rdi+8),*(unsigned short*)($rdi+12)
 bt 12
 disable 1
 continue
end
break tokenize
commands
 silent
 printf "SOURCE_NODE tokenize_entry\\n"
 bt 12
 disable 2
 continue
end
run /tmp/poc
