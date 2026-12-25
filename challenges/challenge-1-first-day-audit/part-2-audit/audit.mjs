// STEP 1: the guard first.
import '../../../toolkit/guard.js';
import fs from 'node:fs';
import { GetAccessKeyLastUsedCommand, GetAccountPasswordPolicyCommand, ListAccessKeysCommand, ListUsersCommand } from '@aws-sdk/client-iam';
import { GetBucketPolicyStatusCommand, GetPublicAccessBlockCommand, ListBucketsCommand } from '@aws-sdk/client-s3';
import { iam as makeIam, s3 as makeS3 } from '../../../toolkit/aws.js';
import { main } from '../../../toolkit/part.js';
import { ROOT_FILE, seedAccount } from '../part-1-seed/seed-account.mjs';

export const title = 'Challenge 1, part 2: the audit script';

// A finding has the AWS name of the check, a plain title, the thing at fault and what to do.
export const finding = (id, name, resource, fix, extra = {}) => ({ id, name, resource, fix, ...extra });

const missing = (error) => error.name.startsWith('NoSuch');

// STEP 2: the root user's keys. Provided: it reads the small file from part 1.
export function checkRoot(rootFile = ROOT_FILE) {
  const root = JSON.parse(fs.readFileSync(rootFile, 'utf8'));
  return root.accessKeys > 0
    ? [finding('IAM.4', 'Root user has an access key', 'root', 'Delete the root access keys and use roles or IAM users instead')]
    : [];
}

// STEP 3: the password policy. Missing is a finding. So is a weak one (under 14 characters, or a missing character type).
export async function checkPasswordPolicy(iam) {
  try {
    const { PasswordPolicy } = await iam.send(
      new GetAccountPasswordPolicyCommand({})
    );

    const weak = PasswordPolicy.MinimumPasswordLength < 14;

    const missingTypes = [
      !PasswordPolicy.RequireSymbols,
      !PasswordPolicy.RequireNumbers,
      !PasswordPolicy.RequireUppercaseCharacters,
      !PasswordPolicy.RequireLowercaseCharacters,
    ].some(Boolean);

    if (weak || missingTypes) {
      return [
        finding(
          'IAM.7',
          weak
            ? 'Password policy under 14 characters'
            : 'Password policy missing character types',
          'account',
          'Require at least 14 characters and all four character types'
        ),
      ];
    }

    return [];
  } catch (error) {
    if (missing(error)) {
      return [
        finding(
          'IAM.7',
          'Account has no password policy',
          'account',
          'Create a password policy requiring at least 14 characters and all four character types'
        ),
      ];
    }
    throw error;
  }
}

// STEP 4: buckets that the whole internet can read. A bucket is public when its policy says so
// and the bucket does not restrict public policies.
export async function checkBuckets(s3) {
  const { Buckets = [] } = await s3.send(
    new ListBucketsCommand({})
  );

  const findings = [];

  for (const bucket of Buckets) {
    let isPublic = false;
    let restrictPublicBuckets = false;

    try {
      const result = await s3.send(
        new GetBucketPolicyStatusCommand({
          Bucket: bucket.Name,
        })
      );

      isPublic = result.PolicyStatus?.IsPublic ?? false;
    } catch (error) {
      if (error.name !== 'NoSuchBucketPolicy') throw error;
    }

    try {
      const result = await s3.send(
        new GetPublicAccessBlockCommand({
          Bucket: bucket.Name,
        })
      );

      restrictPublicBuckets =
        result.PublicAccessBlockConfiguration?.RestrictPublicBuckets ?? false;
    } catch (error) {
      if (error.name !== 'NoSuchPublicAccessBlockConfiguration') throw error;
    }

    if (isPublic && !restrictPublicBuckets) {
      findings.push(
        finding(
          'S3.2',
          'Bucket is publicly accessible',
          bucket.Name,
          'Remove public bucket policy access or enable RestrictPublicBuckets'
        )
      );
    }
  }

  return findings;
}

// STEP 5: active keys nobody uses. A key with no "last used" date has never been used.
// minAgeDays is how old the idle time must be before it counts: 0 here, because the emulator's keys are new. 45 in a real account.
export async function checkKeys(
  iam,
  { now = new Date(), minAgeDays = 0 } = {}
) {
  const { Users = [] } = await iam.send(
    new ListUsersCommand({})
  );

  const findings = [];
  const minAgeMs = minAgeDays * 86_400_000;

  for (const user of Users) {
    const { AccessKeyMetadata = [] } = await iam.send(
      new ListAccessKeysCommand({
        UserName: user.UserName,
      })
    );

    for (let i = 0; i < AccessKeyMetadata.length; i++) {
      const key = AccessKeyMetadata[i];

      if (key.Status !== 'Active') continue;

      const result = await iam.send(
        new GetAccessKeyLastUsedCommand({
          AccessKeyId: key.AccessKeyId,
        })
      );

      const lastUsed = result.AccessKeyLastUsed?.LastUsedDate;
      const referenceDate = lastUsed || key.CreateDate;

      if (now.getTime() - referenceDate.getTime() < minAgeMs) {
        continue;
      }

      findings.push(
        finding(
          'IAM.22',
          'Active access key is unused',
          `${user.UserName} (key ${i + 1} of ${AccessKeyMetadata.length})`,
          'Deactivate and delete unused access keys; rotate credentials when necessary'
        )
      );
    }
  }

  return findings;
}

// STEP 6: run all four checks and sort the findings so the report is the same every time.
export async function audit({ iam = makeIam(), s3 = makeS3(), rootFile = ROOT_FILE, now, minAgeDays = 0 } = {}) {
  const all = [...checkRoot(rootFile), ...(await checkPasswordPolicy(iam)), ...(await checkBuckets(s3)), ...(await checkKeys(iam, { now, minAgeDays }))];
  return all.sort((a, b) => `${a.id}${a.resource}`.localeCompare(`${b.id}${b.resource}`));
}

export async function run() {
  await seedAccount();
  const findings = await audit();
  return {
    facts: [['Findings', String(findings.length)]],
    head: ['AWS check', 'Finding', 'Where', 'What to do'],
    rows: findings.map((f) => [f.id, f.name, f.resource, f.fix]),
  };
}

main(import.meta.url, run);
