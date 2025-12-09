#!/bin/bash
# 安装phe库（python-paillier）

echo "安装phe库（python-paillier with GMP加速）..."

# 检查是否已安装
python3 -c "import phe" 2>/dev/null
if [ $? -eq 0 ]; then
    echo "✓ phe库已安装"
    python3 -c "import phe; print(f'版本: {phe.__version__}')"
else
    echo "正在安装phe库..."
    pip3 install phe --user
    
    if [ $? -eq 0 ]; then
        echo "✓ phe库安装成功"
        python3 -c "import phe; print(f'版本: {phe.__version__}')"
    else
        echo "❌ phe库安装失败"
        exit 1
    fi
fi

echo ""
echo "测试phe库性能..."
python3 << 'EOF'
from phe import paillier
import time

print("生成2048位密钥...")
start = time.time()
public_key, private_key = paillier.generate_paillier_keypair(n_length=2048)
print(f"  密钥生成: {time.time()-start:.3f}秒")

print("\n测试加密性能...")
start = time.time()
for i in range(100):
    c = public_key.encrypt(i)
enc_time = time.time() - start
print(f"  100次加密: {enc_time:.3f}秒 ({enc_time*10:.2f}ms/次)")

print("\n测试解密性能...")
ciphertexts = [public_key.encrypt(i) for i in range(100)]
start = time.time()
for c in ciphertexts:
    p = private_key.decrypt(c)
dec_time = time.time() - start
print(f"  100次解密: {dec_time:.3f}秒 ({dec_time*10:.2f}ms/次)")

print("\n测试同态加法...")
c1 = public_key.encrypt(42)
c2 = public_key.encrypt(58)
start = time.time()
c_sum = c1 + c2
add_time = time.time() - start
result = private_key.decrypt(c_sum)
print(f"  同态加法: {add_time*1000:.3f}ms")
print(f"  结果验证: 42 + 58 = {result} {'✓' if result == 100 else '✗'}")

print("\n✅ phe库工作正常！")
EOF

