set pagination off
set confirm off
set breakpoint pending on
set follow-exec-mode same
set follow-fork-mode parent
set detach-on-fork on
break cellToVertex
commands
 silent
 printf "SOURCE_NODE cellToVertex\\n"
 printf "cell=%#lx vertexNum=%d out=%p\\n",$rdi,$esi,$rdx
 bt 12
 disable 1
 continue
end
run /tmp/poc
