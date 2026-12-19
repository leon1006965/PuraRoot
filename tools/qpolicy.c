/* qpolicy — query the pulled Android device policy (device_policy).
 * Built against in-tree libsepol. Read-only analysis tool.
 *
 * Usage:
 *   qpolicy <policy> allow <src_type> <class> [dst_type]
 *   qpolicy <policy> whoexec <dst_type>          (file-class execute sources)
 *   qpolicy <policy> who <perm> <class>          (who has <perm> on <class>)
 *   qpolicy <policy> classes <substr>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/policydb/policydb.h>
#include <sepol/handle.h>
#include <sepol/debug.h>
#include <stdarg.h>

static policydb_t pdb;

static void qp_msg(void *varg, sepol_handle_t *h, const char *fmt, ...)
{
	va_list ap;

	(void)varg;
	(void)h;
	fprintf(stderr, "sepol: ");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, "\n");
}

static const char *tname(uint16_t v)
{
	if (v == 0 || v > pdb.p_types.nprim || !pdb.sym_val_to_name[SYM_TYPES])
		return "?";
	return pdb.sym_val_to_name[SYM_TYPES][v - 1];
}

static const char *cname(uint16_t v)
{
	if (v == 0 || v > pdb.p_classes.nprim || !pdb.sym_val_to_name[SYM_CLASSES])
		return "?";
	return pdb.sym_val_to_name[SYM_CLASSES][v - 1];
}

/* does type `want` have rule-source/dest `s` (exact or via attribute)? */
static int type_matches(uint16_t s, uint16_t want)
{
	if (s == want)
		return 1;
	if (want == 0 || want > pdb.p_types.nprim)
		return 0;
	return ebitmap_get_bit(&pdb.type_attr_map[want - 1], s - 1);
}

static void collect_perms(hashtab_t h, uint32_t bits, const char *cls,
			  char *out, size_t outsz)
{
	unsigned int i;

	if (!h)
		return;
	for (i = 0; i < h->size; i++) {
		hashtab_ptr_t n = h->htable[i];

		for (; n; n = n->next) {
			perm_datum_t *pd = n->datum;

			if (!pd)
				continue;
			if (pd->s.value > 0 && pd->s.value <= 32 &&
			    (bits & (1u << (pd->s.value - 1)))) {
				if (out[0])
					strncat(out, ",", outsz - strlen(out) - 1);
				strncat(out, (const char *)n->key,
					outsz - strlen(out) - 1);
			}
		}
	}
	(void)cls;
}

static void dump_class_avtab(avtab_t *t, uint16_t src, uint16_t dst,
			     uint16_t cls, const char *cls_name, int want_all)
{
	uint32_t i;

	if (!t || !t->htable)
		return;
	for (i = 0; i < t->nslot; i++) {
		avtab_ptr_t n;

		for (n = t->htable[i]; n; n = n->next) {
			char pbuf[512];

			if (!(n->key.specified & AVTAB_ALLOWED))
				continue;
			if (src && !type_matches(n->key.source_type, src))
				continue;
			if (cls && n->key.target_class != cls)
				continue;
			if (!want_all && dst &&
			    !type_matches(n->key.target_type, dst))
				continue;
			if (cls_name && strcmp(cname(n->key.target_class),
					       cls_name) != 0)
				continue;
			pbuf[0] = 0;
			{
				class_datum_t *cd =
					pdb.class_val_to_struct ?
					pdb.class_val_to_struct[n->key.target_class - 1] :
					NULL;

				if (cd) {
					collect_perms(cd->permissions.table,
						      n->datum.data, NULL,
						      pbuf, sizeof(pbuf));
					if (cd->comdatum)
						collect_perms(cd->comdatum->permissions.table,
							      n->datum.data,
							      NULL, pbuf,
							      sizeof(pbuf));
				}
			}
			printf("  allow %-28s %-16s %-32s { %s }\n",
			       tname(n->key.source_type),
			       cname(n->key.target_class),
			       tname(n->key.target_type), pbuf);
		}
	}
}

int main(int argc, char **argv)
{
	FILE *fp;
	policy_file_t pf;
	const char *mode;

	if (argc < 3) {
		fprintf(stderr, "usage: %s <policy> <allow|whoexec|who|classes> ...\n",
			argv[0]);
		return 2;
	}
	fp = fopen(argv[1], "rb");
	if (!fp) {
		perror("fopen");
		return 1;
	}
	policydb_init(&pdb);
	policy_file_init(&pf);
	pf.type = PF_USE_STDIO;
	pf.fp = fp;
	pf.handle = sepol_handle_create();
	sepol_msg_set_callback(pf.handle, qp_msg, NULL);
	if (policydb_read(&pdb, &pf, 1) != 0) {
		fprintf(stderr, "policydb_read failed\n");
		return 1;
	}
	fclose(fp);

	mode = argv[2];

	if (strcmp(mode, "allow") == 0 && argc >= 5) {
		type_datum_t *st = hashtab_search(pdb.p_types.table, argv[3]);
		class_datum_t *cl = hashtab_search(pdb.p_classes.table, argv[4]);
		type_datum_t *dt = (argc >= 6) ?
			hashtab_search(pdb.p_types.table, argv[5]) : NULL;

		if (!st) {
			fprintf(stderr, "no such source type: %s\n", argv[3]);
			return 1;
		}
		printf("== allow %s %s%s%s ==\n", argv[3], argv[4],
		       argc >= 6 ? " -> " : "", argc >= 6 ? argv[5] : "");
		dump_class_avtab(&pdb.te_avtab, st->s.value,
				 dt ? dt->s.value : 0,
				 cl ? cl->s.value : 0,
				 argc >= 6 ? NULL : argv[4], argc < 6);
		dump_class_avtab(&pdb.te_cond_avtab, st->s.value,
				 dt ? dt->s.value : 0,
				 cl ? cl->s.value : 0,
				 argc >= 6 ? NULL : argv[4], argc < 6);
	} else if (strcmp(mode, "whoexec") == 0 && argc >= 4) {
		type_datum_t *dt = hashtab_search(pdb.p_types.table, argv[3]);
		class_datum_t *cl = hashtab_search(pdb.p_classes.table, "file");

		if (!dt || !cl) {
			fprintf(stderr, "lookup failed\n");
			return 1;
		}
		printf("== who can file-execute %s ==\n", argv[3]);
		dump_class_avtab(&pdb.te_avtab, dt->s.value, dt->s.value,
				 cl->s.value, NULL, 0);
		dump_class_avtab(&pdb.te_cond_avtab, dt->s.value, dt->s.value,
				 cl->s.value, NULL, 0);
	} else if (strcmp(mode, "who") == 0 && argc >= 5) {
		/* who has perm argv[3] on class argv[4] (any target) */
		uint32_t i;
		class_datum_t *cl = hashtab_search(pdb.p_classes.table, argv[4]);
		uint32_t bit = 0;

		if (!cl) {
			fprintf(stderr, "no such class: %s\n", argv[4]);
			return 1;
		}
		{
			char pbuf[8] = "";

			collect_perms(cl->permissions.table, 0xffffffffu,
				      argv[4], pbuf, sizeof(pbuf));
			(void)pbuf;
		}
		/* find perm bit */
		{
			hashtab_ptr_t n;
			unsigned int b;

			for (b = 0; b < cl->permissions.table->size && !bit; b++)
				for (n = cl->permissions.table->htable[b]; n;
				     n = n->next)
					if (strcmp((const char *)n->key, argv[3]) == 0)
						bit = ((perm_datum_t *)n->datum)->s.value;
		}
		if (!bit) {
			fprintf(stderr, "no such perm: %s in %s\n", argv[3],
				argv[4]);
			return 1;
		}
		printf("== who has %s:%s ==\n", argv[4], argv[3]);
		for (i = 1; i <= pdb.p_types.nprim; i++) {
			char pbuf[512];

			pbuf[0] = 0;
			dump_class_avtab(&pdb.te_avtab, i, 0, cl->s.value,
					 argv[4], 0);
			(void)pbuf;
		}
		/* simpler: reuse allow walker with per-type loop but only print
		 * matching perm — do it inline */
		{
			uint32_t s;

			for (s = 0; s < pdb.te_avtab.nslot; s++) {
				avtab_ptr_t n;

				for (n = pdb.te_avtab.htable[s]; n;
				     n = n->next) {
					char pbuf[512];

					if (!(n->key.specified & AVTAB_ALLOWED) ||
					    n->key.target_class != cl->s.value)
						continue;
					if (!(n->datum.data &
					      (1u << (bit - 1))))
						continue;
					pbuf[0] = 0;
					printf("  allow %-28s %-16s %s\n",
					       tname(n->key.source_type),
					       cname(n->key.target_class),
					       tname(n->key.target_type));
				}
			}
		}
	} else if (strcmp(mode, "whexec") == 0 && argc >= 4) {
		/* all sources that may file-execute the given target type */
		type_datum_t *dt = hashtab_search(pdb.p_types.table, argv[3]);
		class_datum_t *cl = hashtab_search(pdb.p_classes.table, "file");
		uint32_t s;

		if (!dt || !cl) {
			fprintf(stderr, "lookup failed\n");
			return 1;
		}
		printf("== who can file-execute %s ==\n", argv[3]);
		for (s = 0; s < pdb.te_avtab.nslot; s++) {
			avtab_ptr_t n;

			for (n = pdb.te_avtab.htable[s]; n; n = n->next) {
				char pbuf[512];

				if (!(n->key.specified & AVTAB_ALLOWED) ||
				    n->key.target_class != cl->s.value)
					continue;
				if (!type_matches(n->key.target_type,
						   dt->s.value))
					continue;
				if (!(n->datum.data &
				      ((1u << 4) | (1u << 5))))
					continue; /* execute=5? printed anyway */
				pbuf[0] = 0;
				{
					class_datum_t *cd =
						pdb.class_val_to_struct ?
						pdb.class_val_to_struct[n->key.target_class - 1] : NULL;

					if (cd)
						collect_perms(cd->permissions.table,
							      n->datum.data, NULL,
							      pbuf, sizeof(pbuf));
				}
				if (!strstr(pbuf, "execute"))
					continue;
				printf("  allow %-28s file  %-32s { %s }\n",
				       tname(n->key.source_type),
				       tname(n->key.target_type), pbuf);
			}
		}
	} else if (strcmp(mode, "whohas") == 0 && argc >= 5) {
		/* all sources with <perm> on <class> (any/any target) */
		class_datum_t *cl = hashtab_search(pdb.p_classes.table, argv[4]);
		uint32_t bit = 0, s;

		if (!cl) {
			fprintf(stderr, "no such class\n");
			return 1;
		}
		{
			hashtab_ptr_t n;
			unsigned int b;

			for (b = 0; b < cl->permissions.table->size && !bit; b++)
				for (n = cl->permissions.table->htable[b]; n;
				     n = n->next)
					if (strcmp((const char *)n->key,
						   argv[3]) == 0)
						bit = ((perm_datum_t *)n->datum)->s.value;
			if (!bit && cl->comdatum)
				for (b = 0; b < cl->comdatum->permissions.table->size && !bit; b++)
					for (n = cl->comdatum->permissions.table->htable[b]; n;
					     n = n->next)
						if (strcmp((const char *)n->key,
							   argv[3]) == 0)
							bit = ((perm_datum_t *)n->datum)->s.value;
		}
		if (!bit) {
			fprintf(stderr, "no such perm %s in %s\n", argv[3],
				argv[4]);
			return 1;
		}
		printf("== who has %s:%s ==\n", argv[4], argv[3]);
		for (s = 0; s < pdb.te_avtab.nslot; s++) {
			avtab_ptr_t n;

			for (n = pdb.te_avtab.htable[s]; n; n = n->next) {
				if (!(n->key.specified & AVTAB_ALLOWED) ||
				    n->key.target_class != cl->s.value)
					continue;
				if (!(n->datum.data & (1u << (bit - 1))))
					continue;
				printf("  allow %-28s %-16s %s\n",
				       tname(n->key.source_type),
				       cname(n->key.target_class),
				       tname(n->key.target_type));
			}
		}
	} else if (strcmp(mode, "whotrans") == 0 && argc >= 4) {
		/* type_transition rules whose OBJECT is the given file type:
		 * domain entered when init execs that file */
		type_datum_t *ft = hashtab_search(pdb.p_types.table, argv[3]);
		uint32_t s;

		if (!ft) {
			fprintf(stderr, "no such type\n");
			return 1;
		}
		printf("== type_transition * %s -> domain ==\n", argv[3]);
		for (s = 0; s < pdb.te_avtab.nslot; s++) {
			avtab_ptr_t n;

			for (n = pdb.te_avtab.htable[s]; n; n = n->next) {
				if (!(n->key.specified & AVTAB_TRANSITION) ||
				    n->key.target_type != ft->s.value)
					continue;
				printf("  %-28s %s:process  ->  %s\n",
				       tname(n->key.source_type),
				       cname(n->key.target_class),
				       tname((uint16_t)n->datum.data));
			}
		}
	} else if (strcmp(mode, "trans2") == 0 && argc >= 4) {
		/* given a DOMAIN: which file types + source domains transition into it */
		type_datum_t *dt = hashtab_search(pdb.p_types.table, argv[3]);
		uint32_t s;

		if (!dt) {
			fprintf(stderr, "no such domain\n");
			return 1;
		}
		printf("== type_transition * -> %s ==\n", argv[3]);
		for (s = 0; s < pdb.te_avtab.nslot; s++) {
			avtab_ptr_t n;

			for (n = pdb.te_avtab.htable[s]; n; n = n->next) {
				if (!(n->key.specified & AVTAB_TRANSITION) ||
				    (uint16_t)n->datum.data != dt->s.value)
					continue;
				printf("  %-24s exec %-28s -> %s\n",
				       tname(n->key.source_type),
				       tname(n->key.target_type),
				       tname((uint16_t)n->datum.data));
			}
		}
	} else if (strcmp(mode, "transfrom") == 0 && argc >= 4) {
		/* type_transition <src_domain> <file>:process -> domain */
		type_datum_t *st = hashtab_search(pdb.p_types.table, argv[3]);
		uint32_t s;

		if (!st) {
			fprintf(stderr, "no such source\n");
			return 1;
		}
		printf("== type_transition %s <file> -> domain ==\n", argv[3]);
		for (s = 0; s < pdb.te_avtab.nslot; s++) {
			avtab_ptr_t n;

			for (n = pdb.te_avtab.htable[s]; n; n = n->next) {
				if (!(n->key.specified & AVTAB_TRANSITION) ||
				    !type_matches(n->key.source_type, st->s.value))
					continue;
				printf("  exec %-30s -> %s\n",
				       tname(n->key.target_type),
				       tname((uint16_t)n->datum.data));
			}
		}
	} else if (strcmp(mode, "classes") == 0 && argc >= 4) {
		uint32_t i;

		for (i = 1; i <= pdb.p_classes.nprim; i++) {
			const char *n = cname((uint16_t)i);

			if (strcasestr(n, argv[3]))
				printf("  %s\n", n);
		}
	} else {
		fprintf(stderr, "bad mode\n");
		return 2;
	}
	policydb_destroy(&pdb);
	return 0;
}
