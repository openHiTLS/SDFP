# sdf_provider

SDF Provider

构建与测试


1.准备构建目录

cd sdf_provider && mkdir -p ./build && cd ./build

2.生成构建脚本(参数依次是: SDF头文件路径, SDF库文件路径, SDF库名, hitls安装路径)

cmake .. -DSDF_INCLUDE_DIR=/SDF/include -DSDF_LIB_DIR=/SDF/lib -DSDF_NAME=SDF -DHITLS_DIR=/root/hitls

3.执行构建和测试

make && make test
