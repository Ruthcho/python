
# 2. בדיקת מספר מילים במחרוזת –
# כתבו תוכנית שקולטת מחרוזת, ומדפיסה כמה מילים יש בה ע&quot;פ הרווחים.
# 1. האם המחרוזת היא פולינדרום?
# כתבו תוכנית המבקשת מהמשתמש להכניס מחרוזת, ולאחר מכן מדפיסה הודעה
# word= input("enter a word")
# i=0
# j=-1
# for x in range (int(len(word)/2)):
#    if word[i]!=word[j]:
#        print("the word is not palindrome")
#        exit(1)
#    i+=1
#    j-=1
# print("the word is palindrome")
# 2. בדיקת מספר מילים במחרוזת –
# כתבו תוכנית שקולטת מחרוזת, ומדפיסה כמה מילים יש בה ע&quot;פ הרווחים.
# words = input("enter a sentence: ")
#
# if len(words)==0:
#     print("0")
#     exit(1)
# counter = 1
# for x in range (len(words)):
#     if words[x]==' ':
#         counter+=1
# print("in this sentence you enter " + str(counter) + " words")
# 3.

sentence = input("Enter a sentence: ")
if len(sentence) == 0:
    exit("no begin letters")
begin_letters = sentence[0]
for x in range(len(sentence) - 1):
    if sentence[x] == " ":
        begin_letters = begin_letters + sentence[x + 1]
print(begin_letters)