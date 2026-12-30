/* LD_PRELOAD fixture: a library without ML-DSA-65, as the module's capability
 * probe sees it. Only a server that loads libcrypto dynamically is affected. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <openssl/evp.h>

EVP_SIGNATURE *
EVP_SIGNATURE_fetch(OSSL_LIB_CTX *ctx, const char *name, const char *propq)
{
    EVP_SIGNATURE *(*next)(OSSL_LIB_CTX *, const char *, const char *);

    *(void **) &next = dlsym(RTLD_NEXT, "EVP_SIGNATURE_fetch");
    return strcmp(name, "ML-DSA-65") == 0 ? NULL : next(ctx, name, propq);
}
