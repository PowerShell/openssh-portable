/* 	$OpenBSD: tests.c,v 1.2 2026/06/16 08:15:35 dtucker Exp $ */
/*
 * Regress test for crypto ergonomic API
 *
 * Placed in the public domain
 */

#include "includes.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "../test_helper/test_helper.h"
#include "sshbuf.h"
#include "umac.h"

void mldsa_tests(void);
void mlkem_tests(void);
void ed25519_tests(void);
void mldsa_eddsa_tests(void);

struct sshbuf *load_text_file(const char *name);
char *get_json_string(struct sshbuf *content, const char *key, int consume);

static struct sshbuf *
load_file(const char *name)
{
	struct sshbuf *ret = NULL;

	ASSERT_INT_EQ(sshbuf_load_file(test_data_file(name), &ret), 0);
	ASSERT_PTR_NE(ret, NULL);
	return ret;
}

struct sshbuf *
load_text_file(const char *name)
{
	struct sshbuf *ret = load_file(name);
	const u_char *p;
	size_t len;

	/* Trim whitespace at EOL */
	for (p = sshbuf_ptr(ret); (len = sshbuf_len(ret)) > 0;) {
		len--;
		if (p[len] == '\r' || p[len] == '\t' ||
		    p[len] == ' ' || p[len] == '\n')
			ASSERT_INT_EQ(sshbuf_consume_end(ret, 1), 0);
		else
			break;
	}
	/* \0 terminate */
	ASSERT_INT_EQ(sshbuf_put_u8(ret, 0), 0);
	return ret;
}


/*
 * Simple JSON-ish parser for test vectors.
 * Extracts the value for a given key.
 * Errors cause ASSERT_* failures.
 */
char *
get_json_string(struct sshbuf *content, const char *key, int consume)
{
	struct sshbuf *tmp;
	char *k, *ret;
	size_t off, end_off;
	u_char c;

	tmp = sshbuf_fromb(content);
	ASSERT_PTR_NE(tmp, NULL);
	ASSERT_INT_GT(asprintf(&k, "\"%s\"", key), 0);
	if (sshbuf_find(tmp, 0, k, strlen(k), &off) != 0) {
		fprintf(stderr, "Key %s not found in JSON\n", k);
		ASSERT_INT_EQ(1, 0);
	}
	ASSERT_INT_EQ(sshbuf_consume(tmp, off + strlen(k)), 0);
	free(k);

	/* Skip colon, spaces, commas */
	while (sshbuf_len(tmp) > 0) {
		c = *sshbuf_ptr(tmp);
		if (isspace(c) || c == ':' || c == ',')
			ASSERT_INT_EQ(sshbuf_consume(tmp, 1), 0);
		else
			break;
	}
	/* Expect opening quote */
	ASSERT_INT_EQ(sshbuf_get_u8(tmp, &c), 0);
	ASSERT_CHAR_EQ(c, '"');
	/* Find closing quote */
	ASSERT_INT_EQ(sshbuf_find(tmp, 0, "\"", 1, &end_off), 0);
	ASSERT_PTR_NE(ret = malloc(end_off + 1), NULL);
	memcpy(ret, sshbuf_ptr(tmp), end_off);
	ret[end_off] = '\0';
	if (consume) {
		ASSERT_INT_EQ(sshbuf_consume(tmp, end_off), 0);
		ASSERT_INT_EQ(sshbuf_consume_upto_child(content, tmp), 0);
	}
	sshbuf_free(tmp);
	return ret;
}

static void
umac_tests(void)
{
	/*
	 * RFC 4418 appendix vectors, with full UMAC-128 tags from
	 * Nettle's testsuite/umac-test.c.
	 */
	static const struct {
		long len;
		const char *tag64;
		const char *tag128;
	} vectors[] = {
		{ 0, "6e155fad26900be1",
		    "32fedb100c79ad58f07ff7643cc60465" },
		{ 3, "44b5cb542f220104",
		    "185e4fe905cba7bd85e4c2dc3d117d8d" },
		{ 1024, "26bf2f5d60118bd9",
		    "7a54abe04af82d60fb298c3cbd195bcb" },
		{ 32768, "27f8ef643b0d118d",
		    "7b136bd911e4b734286ef2be501f2c3c" }
	};
	static const u_char key[16] = "abcdefghijklmnop";
	union {
		u_char bytes[16];
		uint64_t align;
	} tag;
	union {
		u_char bytes[8];
		uint64_t align;
	} nonce;
	u_char msg[32768], expected[16];
	struct umac_ctx *ctx;
	size_t i;

	memset(msg, 'a', sizeof(msg));
	memcpy(nonce.bytes, "bcdefghi", sizeof(nonce.bytes));
	for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
		TEST_START("UMAC-64 known answer");
		test_subtest_info("message length %ld", vectors[i].len);
		ASSERT_PTR_NE(ctx = umac_new(key), NULL);
		ASSERT_INT_EQ(umac_update(ctx, msg, vectors[i].len), 1);
		memset(tag.bytes, 0xa5, sizeof(tag.bytes));
		ASSERT_INT_EQ(umac_final(ctx, tag.bytes, nonce.bytes), 1);
		hex2bin(expected, vectors[i].tag64, 8);
		ASSERT_MEM_EQ(tag.bytes, expected, 8);
		ASSERT_MEM_FILLED_EQ(tag.bytes + 8, 0xa5, 8);
		ASSERT_INT_EQ(umac_delete(ctx), 1);
		TEST_DONE();

		TEST_START("UMAC-128 known answer");
		test_subtest_info("message length %ld", vectors[i].len);
		ASSERT_PTR_NE(ctx = umac128_new(key), NULL);
		ASSERT_INT_EQ(umac128_update(ctx, msg, vectors[i].len), 1);
		memset(tag.bytes, 0xa5, sizeof(tag.bytes));
		ASSERT_INT_EQ(umac128_final(ctx, tag.bytes, nonce.bytes), 1);
		hex2bin(expected, vectors[i].tag128, sizeof(expected));
		ASSERT_MEM_EQ(tag.bytes, expected, sizeof(expected));
		ASSERT_INT_EQ(umac128_delete(ctx), 1);
		TEST_DONE();
	}
}

void
tests(void)
{
	umac_tests();
#ifdef USE_MLDSA
	mldsa_tests();
#endif
#ifdef USE_MLKEM768X25519
	mlkem_tests();
#endif
	ed25519_tests();
#ifdef USE_MLDSA
	mldsa_eddsa_tests();
#endif
}

void
benchmarks(void)
{
	/* none */
}
