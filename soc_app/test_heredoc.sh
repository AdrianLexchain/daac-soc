#!/bin/bash
mkdir -p /tmp/daac-test
cat > /tmp/daac-test/test.txt << 'EOF'
Hello from heredoc
Line 2 with special chars: $HOME `backticks` "quotes"
EOF
cat /tmp/daac-test/test.txt
