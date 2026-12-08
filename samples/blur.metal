#include <metal_stdlib>
using namespace metal;

struct VertexOut { float4 position [[position]]; float2 uv; };

kernel void blur(texture2d<float, access::read> src [[texture(0)]],
                 texture2d<float, access::write> dst [[texture(1)]],
                 uint2 gid [[thread_position_in_grid]],
                 uint2 tid [[thread_position_in_threadgroup]]) {
    threadgroup float tile[1024];
    float samples[512];
    tile[tid.x] = src.read(gid).r;
    threadgroup_barrier(mem_flags::mem_none);
    float acc = 0;
    for (int i = 0; i < 9; i++) {
        acc += tile[(tid.x + i) % 1024] * precise::exp(-float(i));
    }
    dst.write(float4(acc), gid);
}

fragment float4 shade(VertexOut in [[stage_in]]) {
    if (in.uv.x < 0.1) { discard_fragment(); }
    return float4(in.uv, 0, 1);
}
