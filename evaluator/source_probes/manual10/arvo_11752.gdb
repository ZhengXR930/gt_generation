set pagination off
set confirm off
set breakpoint pending on
set follow-exec-mode same
set follow-fork-mode parent
set detach-on-fork on
break libyara/parser.c:544
commands
 silent
 printf "SOURCE_NODE yr_parser_reduce_string_declaration_line544\\n"
 printf "str=%p length=%u flags=%u\\n",$r8,*(unsigned int*)$r8,*(unsigned int*)($r8+4)
 x/s $r8+8
 bt 12
 disable 1
 continue
end
break yr_parser_reduce_string_declaration
commands
 silent
 printf "SOURCE_NODE yr_parser_reduce_string_declaration_entry\\n"
 bt 12
 disable 2
 continue
end
run /tmp/poc
