// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package redact

import "strings"

// givenNames are common first names from many countries. A capitalised word
// from this list followed by another capitalised word is read as a person's
// name. Names that are also everyday English words, months, cities or
// technical words (Will, Grant, May, Austin, Ruby) are left out: they only
// count where the text itself says that a name follows.
var givenNames = wordSet(`
aaron abby abdul abdullah abigail abraham ada adam addison adebayo adel adele adrian adriana agnes agnieszka ahmad ahmed aidan aiko aisha
ajay akash akira alain alan alana alba albert alberto alejandra alejandro aleksandr aleksandra alessandra alessandro alessia alexa
alexander alexandra alexandre alexandru alexei alexey alfonso alfred alfredo ali alice alicia alina alisha alison allan allison alma alvaro
alyssa amanda amara amelia amina amir amit amita amy ana anastasia anders anderson andre andrea andreas andrei andres andrew andrey
andrzej andy angela angelica angelina angelo aniket anil anita anja anjali ankit ankita ann anna annabelle anne annette annie
anthony antoine anton antonella antonia antonio anu anuj anushka apurva arash archana arjun armando arnaud arnold artem arthur arturo arun
aruna arvind asha asher ashish ashley ashok ashwin asif astrid atsushi audrey aurelie aurora ava avery aya ayesha ayumi azra
babak barbara barry bartosz bashir beatrice beatriz becky belinda ben benedict benjamin bernadette bernard bernardo bernd bertha beth
bethany betty beverly bhavesh bhavna biju bilal birgit bjorn blake bob bogdan bonnie boris brad bradley brandon brenda brendan brent bret brett
brian brianna bridget britney brittany bruce bruno bryan bryce caitlin callum camila camille candace carl carla carlo carlos carly carmen
carol carole caroline carolyn carrie cassandra catalina catarina catherine cathy cecilia cedric celia celine cesar chad chandra
charlene charles charlie chen cheng cherie cheryl chiara chidi chinedu chloe chris christa christian christiane christina christine christoph
christophe christopher christy chukwu cindy claire clara clarence clarissa claudia claudio clement clifford colin colleen conor connor
constance corey corinne cornelia cory courtney craig cristian cristiana cristina curtis cynthia cyril daisuke damian damien dan dana daniel
daniela daniele danielle danny daphne darius darlene darrell darren daryl dave david davide deanna deborah debra deepa deepak deepika
deirdre delia demetrius denise dennis derek desiree desmond devika devin dewayne dhruv diana diane diego dieter dilip dimitar
dimitri dimitrios dinesh divya dmitri dmitry dolores dominic dominik dominika dominique donald donna dora doreen dorian doris dorothy doug
douglas duane duncan dustin dwayne dylan earl ebony eddie edgar edith edmund eduardo edward edwin eileen ekaterina elaine eleanor elena
eleni elias elijah elisa elisabeth elise eliza elizabeth ella ellen elliot elliott elsa elsie elvira emeka emil emilia emilie emiliano emilio emily
emma emmanuel enrico enrique eric erica erich erik erika erin ernest ernesto esperanza esteban estelle esther ethan etienne eugene eunice eva
evan evelyn evgeny fabian fabio fabrice farah farhan farid fatima fatimah federica federico felicia felipe felix ferdinand fernanda fernando
filip filippo fiona francesca francesco franck francois francoise franz freya frida frieda friedrich fumiko gabriel gabriela
gabriele gabriella gareth garry gary gaurav gavin geert geoffrey george georges georgina gerald geraldine gerard gerardo gerd gerhard gertrude
giacomo gianluca gilbert gilles gina giorgia giorgio giovanna giovanni gisela giulia giuseppe gladys glen glenda glenn gloria gopal gordon graham
greg gregor gregory greta guadalupe guillaume guillermo gunnar gunter gustavo gwen gwendolyn hamza hana hannah hans harald hari harish
haroon harold harriet harry haruka haruki harvey hasan hassan hayley heather hector heidi heinrich heinz helen helena helene helga helmut hemant
henri henrietta henrik henrique henry herbert herman hermann hiroko hiroshi holger howard hubert hugh hugo humberto hussein ian ibrahim
ignacio igor ilaria ilse imani imran indira ines inga inge ingeborg ingrid irena irene irina irma isaac isabel isabella isabelle isaiah ishaan
ismael ivan ivana jacek jacinta jackie jacob jacqueline jacques jaime jake jakob jakub jamal james jamie jan jana jane janet janice jared jaroslav
jasmine jason javier jay jayden jaydeep jean jeanette jeanne jeff jeffery jeffrey jelena jenna jennifer jenny jens jeremiah jeremy jerome
jerry jesse jessica jesus jill jim jimmy jin jitendra joan joana joann joanna joanne joao joaquin jocelyn jochen jodi joe joel joerg johan johanna
johannes john johnathan johnny jon jonas jonathan joost jorge jose josef josefina joseph josephine josh joshua josiah juan juana judith judy
julia julian juliana julie juliet juliette julio julius jun junichi jurgen justin justyna jyoti kaitlin kamal kamala kamil kareem karen karim karin karina karl
karolina kartik kasia katarina katarzyna kate katherine kathleen kathryn kathy katie katja katrin katrina kavita kavya kayla kazuo keiko keith kelly
kelsey ken kendra kenji kenneth kenta kerry kerstin keshav kevin khadija khalid khaled kieran kim kimberly kiran kirsten kirsty klaus konstantin
krishna krista kristen kristian kristin kristina kristof krystal krzysztof kumar kunal kurt kwame kyle kylie lakshmi larissa larry lars laszlo latoya laura
lauren laurence laurent laurie lawrence leah leandro leena leila leonard leonardo leonid leonie leroy leslie leticia lewis liam lidia
lillian lina linda lindsay lindsey lionel lisa lloyd lois lorena lorenzo loretta lori lorraine louis louise lourdes luan luca lucas lucia luciana
luciano lucie lucille lucinda lucy ludmila ludwig luigi luis luisa lukas lukasz luke lydia lynette lynn mabel madeleine madhav madhu magdalena mahesh
mahmoud malik mallory mandy manish manisha manoj manuel manuela marc marcel marcela marcelo marcin marco marcos marcus margaret margarita margot
maria mariana mariano marie marilyn marina mario marion marisol marissa marius marjorie marlene marta martha martin martina marvin mary maryam
masako masashi massimo mateo mateusz mathias mathieu mathilde matilda matteo matthew matthias matthieu maureen maurice mauricio maurizio
maxime maximilian maya mayank meera megan megha mehmet mei meghan melanie melinda melissa meredith mia michael michaela michal
michel michele micheal michelle michiko miguel mihai mikael mike mikhail mila mildred milena milton mina minh mira miranda miriam mirko misha
mitchell mohamed mohammad mohammed mohan mohit moira molly mona monica monika monique morgan moritz moses muhammad mukesh muriel murray mustafa myra
myriam nadia nadine nadja nancy naoko naomi narendra natalia natalie nataliya natasha nathalie nathan nathaniel navin neal neelam neha neil nelson nenad
nicholas nichole nick nicola nicolas nicole niels nigel nihal nikhil nikita nikolai nikolaos nikolaus nils nina nisha nitin noah noel noemi nora noriko norma
norman nuno octavia odette ola olaf oleg olga oliver olivia olivier omar oscar oskar osvaldo otto oumar owen pablo paige pamela pankaj paola paolo
pascal patrice patricia patricio patrick patrik patrycja patti paul paula pauline paulo pavel pawel pedro peggy penelope pernille perry pete peter petra
philip philipp philippe phillip phoebe phyllis pierre pietro pilar piotr pooja prakash pranav prashant pratik praveen preeti priya priyanka
rachael rachel radek radoslav rafael raffaele raghav rahul raj rajan rajesh rajiv rakesh ralf ralph ramesh ramon ramona randall randy raquel rashid
rashida raul ravi raymond rebecca regina reinhard rekha rene renata renate renee reuben ricardo riccardo richard rick ricky rikke rishi rita ritu robert roberta
roberto robin robyn rochelle rodney rodolfo rodrigo roger rohan rohit roland rolf romain ron ronald rory rosa rosalie rosario rosemary rosie ross
roxanne rudolf rui rupert russell ruth ryan sabine sabrina sachin sadia saeed sagar sakura salma salvador salvatore sam samantha samir samuel sandeep
sandhya sandra sandro sanjay sanjeev santosh sara sarah sari sasha satish satoshi saul saurabh savannah scott sean sebastian selena selina serena
sergei sergey sergio seth shabnam shah shane shannon sharon shaun shawn sheila shelby sheldon shelley sherri sherry shirley shivam shreya shruti
shubham siddharth sigrid silvia silvio simon simona simone sinead siobhan snehal sofia soledad sonia sonja sophia sophie soren spencer sridhar srinivas
stacey stacy stanislav stanley stefan stefania stefano steffen stella stephan stephanie stephen steve steven stewart stuart subhash sudhir sujata suman sunil
sunita suresh surya susan susana susanne sushma suzanne suzuki sven svetlana swati sylvain sylvia sylvie tadeusz takashi takeshi tamara tammy tania tanja tanvi tanya
tara tarek tariq tatiana tatyana ted teodor terence teresa terrance terrence terry theo theodore theresa therese thierry thomas thorsten tiago tiffany tim
timothy tina tobias toby todd tom tomas tomasz tommaso tommy toni tony tracey tracy travis trevor tricia trisha tristan troy tuomas tyler tyrone ulrich ulrike uma umberto
umesh ursula usha uwe vadim valentin valentina valeria valerie vanessa vaibhav varun vasily veena vera vernon veronica veronika vicente vicki vicky victor
vijay vikas vikram viktor viktoria vinay vincent vincenzo vinod violeta vishal vivek vivian viviana vladimir vladislav volker waldemar wallace walter wanda wayne wei
wendy werner wesley whitney wilfred wilhelm willem william willie winifred wojciech wolfgang xavier xiao ximena yael yan yana yannick yasmin yasmine
yasuko yolanda yong yosef youssef yoshiko yuki yuko yulia yuri yusuf yves yvette yvonne zachary zahra zainab zara zdenek zeynep zhang zoe zofia zoltan zuzana
`)

// notSurname are capitalised words that follow a first name in the names of
// places, companies and things, not of people.
var notSurname = wordSet(`
a an and api app apps are as at authentication avenue backend bank bay beach blog boulevard bridge building button campus cathedral center centre chapel church city class
client cloud club college committee company conference configuration conjecture constant corp corporation council county court creek database day default demo department
developer directory distribution drive edition email engine error example exception fellowship field file files fork formula foundation framework frontend function gallery garden
gate gateway github gmbh group hall handler harbor header heights hill hospital hotel house id inc index institute instance interface international island issue java javascript json kernel key
lake lane law lemma library license limited linux list llc login ltd machine manager market maven media method metric mode model module mount museum name network node notation number object office on
or package page park parser password path plaza plugin point portal prize process product profile project protocol provider python query request reservoir response rest river road
row rule runtime school schema score script secret section security server service services session set simplex site software solutions sql square staging station status street string studio
support symmetry system table team technologies template test tests the theorem theory to token tool tower town transform tree trust type types university update url user users value variable version
view village was web website will window windows with worker workflow yaml
`)

// notName are values that mean "a name goes here", or a type, not a name.
var notName = wordSet(`
string str text char varchar optional none null nil true false column field input any object required unknown type schema yup joi zod faker name names first last full middle user username
undefined default test example sample customer client patient employee contact sir madam all team everyone there value values var const let func function new self this it not
enter your please select choose missing invalid empty number int integer float boolean bool date uuid serial placeholder label title description must should cannot is has
`)

func wordSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}
