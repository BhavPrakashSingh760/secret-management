#!/bin/bash

REGION="us-west-2"

echo "SecretName,SecretARN,VersionId,CreatedOnUTC" > secrets_current_versions.csv

aws secretsmanager list-secrets \
  --region "$REGION" \
  --query 'SecretList[?DeletedDate==null].[Name,ARN]' \
  --output text |
while IFS=$'\t' read -r NAME ARN; do

    VERSION=$(aws secretsmanager list-secret-version-ids \
        --secret-id "$ARN" \
        --region "$REGION" \
        --query 'Versions[?contains(VersionStages, `AWSCURRENT`)].[VersionId,CreatedDate]' \
        --output json)

    echo "$VERSION" | jq -r --arg name "$NAME" --arg arn "$ARN" '
        .[] | [$name, $arn, .[0], .[1]] | @csv
    ' >> secrets_current_versions.csv

done

echo "Export completed: secrets_current_versions.csv"